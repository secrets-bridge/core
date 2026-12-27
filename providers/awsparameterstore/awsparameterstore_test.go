package awsparameterstore

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/secrets-bridge/core/providers"
)

// fakeSSM records every call so a test can assert not only what came
// back but which API was reached. That matters here: the whole
// metadata/value split rests on the metadata path calling
// DescribeParameters and never GetParameter.
type fakeSSM struct {
	calls []string

	describe   func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error)
	get        func(*ssm.GetParameterInput) (*ssm.GetParameterOutput, error)
	put        func(*ssm.PutParameterInput) (*ssm.PutParameterOutput, error)
	listTags   func(*ssm.ListTagsForResourceInput) (*ssm.ListTagsForResourceOutput, error)
	lastPut    *ssm.PutParameterInput
	lastGet    *ssm.GetParameterInput
	lastDesc   *ssm.DescribeParametersInput
	tagCallsBy []string
}

func (f *fakeSSM) DescribeParameters(_ context.Context, in *ssm.DescribeParametersInput, _ ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error) {
	f.calls = append(f.calls, "DescribeParameters")
	f.lastDesc = in
	if f.describe == nil {
		return &ssm.DescribeParametersOutput{}, nil
	}
	return f.describe(in)
}

func (f *fakeSSM) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.calls = append(f.calls, "GetParameter")
	f.lastGet = in
	if f.get == nil {
		return &ssm.GetParameterOutput{}, nil
	}
	return f.get(in)
}

func (f *fakeSSM) PutParameter(_ context.Context, in *ssm.PutParameterInput, _ ...func(*ssm.Options)) (*ssm.PutParameterOutput, error) {
	f.calls = append(f.calls, "PutParameter")
	f.lastPut = in
	if f.put == nil {
		return &ssm.PutParameterOutput{Version: 1}, nil
	}
	return f.put(in)
}

func (f *fakeSSM) ListTagsForResource(_ context.Context, in *ssm.ListTagsForResourceInput, _ ...func(*ssm.Options)) (*ssm.ListTagsForResourceOutput, error) {
	f.calls = append(f.calls, "ListTagsForResource")
	f.tagCallsBy = append(f.tagCallsBy, aws.ToString(in.ResourceId))
	if f.listTags == nil {
		return &ssm.ListTagsForResourceOutput{}, nil
	}
	return f.listTags(in)
}

func (f *fakeSSM) called(name string) bool {
	for _, c := range f.calls {
		if c == name {
			return true
		}
	}
	return false
}

func newProvider(t *testing.T, f *fakeSSM, cfg providers.Config) *Provider {
	t.Helper()
	if cfg == nil {
		cfg = providers.Config{}
	}
	if _, ok := cfg[ConfigPathPrefix]; !ok {
		cfg[ConfigPathPrefix] = "/team-alpha/uat"
	}
	set, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	return &Provider{client: f, set: set}
}

func md(name string, version int64, typ ssmtypes.ParameterType) ssmtypes.ParameterMetadata {
	return ssmtypes.ParameterMetadata{Name: aws.String(name), Version: version, Type: typ}
}

// --- registration ------------------------------------------------------

func TestRegister(t *testing.T) {
	r := providers.NewRegistry()
	Register(r)
	if _, err := r.Build(context.Background(), Kind, providers.Config{
		ConfigRegion:     "us-east-1",
		ConfigPathPrefix: "/team-alpha/uat",
	}); err != nil {
		// Building reaches the AWS config loader, which may or may not
		// find credentials here. What matters is that the kind resolved.
		if strings.Contains(err.Error(), "no provider registered") {
			t.Fatalf("Register did not register %q: %v", Kind, err)
		}
	}
}

// --- the path prefix is the boundary ------------------------------------

func TestParseConfig_PathPrefixRequired(t *testing.T) {
	_, err := parseConfig(providers.Config{})
	if err == nil || !strings.Contains(err.Error(), ConfigPathPrefix+" is required") {
		t.Fatalf("got %v want pathPrefix-required error", err)
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error should wrap ErrInvalidConfig, got %v", err)
	}
}

// "/" is the whole account, which is exactly what the prefix exists to
// prevent. Accepting it would make the guard decorative.
func TestParseConfig_RootPrefixRefused(t *testing.T) {
	for _, p := range []string{"/", "//", "/.", " / "} {
		t.Run(p, func(t *testing.T) {
			_, err := parseConfig(providers.Config{ConfigPathPrefix: p})
			if err == nil || !strings.Contains(err.Error(), "every parameter in the account") {
				t.Fatalf("prefix %q: got %v want refusal", p, err)
			}
		})
	}
}

func TestParseConfig_PrefixNormalised(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"team-alpha/uat", "/team-alpha/uat"},
		{"/team-alpha/uat/", "/team-alpha/uat"},
		{"/team-alpha//uat", "/team-alpha/uat"},
		{"  /team-alpha/uat  ", "/team-alpha/uat"},
	} {
		t.Run(c.in, func(t *testing.T) {
			set, err := parseConfig(providers.Config{ConfigPathPrefix: c.in})
			if err != nil {
				t.Fatalf("parseConfig(%q): %v", c.in, err)
			}
			if set.pathPrefix != c.want {
				t.Fatalf("prefix %q normalised to %q, want %q", c.in, set.pathPrefix, c.want)
			}
		})
	}
}

func TestResolve_RelativeAndAbsolute(t *testing.T) {
	p := newProvider(t, &fakeSSM{}, nil)
	for _, c := range []struct{ in, want string }{
		{"db", "/team-alpha/uat/db"},
		{"svc/db", "/team-alpha/uat/svc/db"},
		{"/team-alpha/uat/db", "/team-alpha/uat/db"},
	} {
		got, err := p.resolve(providers.SecretRef{Name: c.in})
		if err != nil {
			t.Fatalf("resolve(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("resolve(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The prefix has to hold for an absolute ref and against traversal,
// otherwise a caller could read another tenant's tree.
func TestResolve_OutsidePrefixRefused(t *testing.T) {
	p := newProvider(t, &fakeSSM{}, nil)
	for _, name := range []string{
		"/team-beta/uat/db",
		"/team-alpha/prod/db",
		"../prod/db",
		"/team-alpha/uat/../../team-beta/db",
		"/team-alpha/uatX/db", // prefix match must be path-aware, not string-aware
	} {
		t.Run(name, func(t *testing.T) {
			_, err := p.resolve(providers.SecretRef{Name: name})
			if err == nil {
				t.Fatalf("resolve(%q) should be refused", name)
			}
			if !errors.Is(err, ErrOutsidePrefix) {
				t.Fatalf("resolve(%q): got %v want ErrOutsidePrefix", name, err)
			}
		})
	}
}

// --- the metadata path must not be able to read a value -----------------

func TestGetMetadata_UsesDescribeNeverGetParameter(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
			md("/team-alpha/uat/db", 7, ssmtypes.ParameterTypeSecureString),
		}}, nil
	}}
	p := newProvider(t, f, nil)
	got, err := p.GetMetadata(context.Background(), providers.SecretRef{Name: "db"})
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if f.called("GetParameter") {
		t.Fatal("GetMetadata called GetParameter; the metadata path must never reach a value-returning API")
	}
	if got.Ref.Name != "/team-alpha/uat/db" || got.Version.ID != "7" {
		t.Fatalf("got %+v", got)
	}
	if got.ContentType != textContentType {
		t.Fatalf("ContentType = %q, want %q", got.ContentType, textContentType)
	}
	if got.Checksum != "" {
		t.Fatal("Checksum must stay empty: the control plane must not need a value to fill it")
	}
}

func TestListMetadata_UsesDescribeNeverGetParameter(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
			md("/team-alpha/uat/db", 1, ssmtypes.ParameterTypeSecureString),
		}}, nil
	}}
	p := newProvider(t, f, nil)
	if _, err := p.ListMetadata(context.Background(), providers.ProviderScope{}); err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if f.called("GetParameter") {
		t.Fatal("ListMetadata called GetParameter")
	}
}

func TestGetMetadata_NotFound(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{}, nil
	}}
	p := newProvider(t, f, nil)
	_, err := p.GetMetadata(context.Background(), providers.SecretRef{Name: "missing"})
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("got %v want providers.ErrNotFound", err)
	}
}

// --- listing ------------------------------------------------------------

func TestListMetadata_Paginates(t *testing.T) {
	page := 0
	f := &fakeSSM{describe: func(in *ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		page++
		switch page {
		case 1:
			return &ssm.DescribeParametersOutput{
				Parameters: []ssmtypes.ParameterMetadata{md("/team-alpha/uat/b", 1, ssmtypes.ParameterTypeSecureString)},
				NextToken:  aws.String("tok"),
			}, nil
		default:
			if aws.ToString(in.NextToken) != "tok" {
				t.Errorf("second page did not carry the token, got %q", aws.ToString(in.NextToken))
			}
			return &ssm.DescribeParametersOutput{
				Parameters: []ssmtypes.ParameterMetadata{md("/team-alpha/uat/a", 1, ssmtypes.ParameterTypeSecureString)},
			}, nil
		}
	}}
	p := newProvider(t, f, nil)
	got, err := p.ListMetadata(context.Background(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d entries want 2", len(got))
	}
	if got[0].Ref.Name != "/team-alpha/uat/a" || got[1].Ref.Name != "/team-alpha/uat/b" {
		t.Fatalf("results are not sorted by name: %q, %q", got[0].Ref.Name, got[1].Ref.Name)
	}
}

func TestListMetadata_RecursiveFlagSelectsFilterOption(t *testing.T) {
	for _, c := range []struct {
		recursive any
		want      string
	}{
		{nil, "Recursive"},
		{true, "Recursive"},
		{false, "OneLevel"},
		{"false", "OneLevel"},
	} {
		f := &fakeSSM{}
		cfg := providers.Config{ConfigPathPrefix: "/team-alpha/uat"}
		if c.recursive != nil {
			cfg[ConfigRecursive] = c.recursive
		}
		p := newProvider(t, f, cfg)
		if _, err := p.ListMetadata(context.Background(), providers.ProviderScope{}); err != nil {
			t.Fatalf("ListMetadata: %v", err)
		}
		got := aws.ToString(f.lastDesc.ParameterFilters[0].Option)
		if got != c.want {
			t.Fatalf("recursive=%v produced Option=%q, want %q", c.recursive, got, c.want)
		}
		if v := f.lastDesc.ParameterFilters[0].Values[0]; v != "/team-alpha/uat" {
			t.Fatalf("Path filter value = %q, want the configured prefix", v)
		}
	}
}

// --- tags: opt-in, and filtered before narrowing ------------------------

// Tags cost one call per parameter with no batch API, so they are not
// read unless something needs them.
func TestListMetadata_TagsOffMakesNoTagCalls(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
			md("/team-alpha/uat/db", 1, ssmtypes.ParameterTypeSecureString),
		}}, nil
	}}
	p := newProvider(t, f, nil)
	if _, err := p.ListMetadata(context.Background(), providers.ProviderScope{}); err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if f.called("ListTagsForResource") {
		t.Fatal("tags are off; ListMetadata must not pay for a tag call per parameter")
	}
}

// Setting a tag filter has to turn the tag read on, or the filter would
// match nothing and quietly return an empty catalog.
func TestParseConfig_TagFilterForcesTagRead(t *testing.T) {
	set, err := parseConfig(providers.Config{
		ConfigPathPrefix: "/team-alpha/uat",
		ConfigTagFilter:  map[string]string{"tenant": "team-alpha"},
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !set.tags {
		t.Fatal("a tagFilter without a tag read would match nothing; it must force tags on")
	}
}

// The core#39 lesson: filter on the FULL tag set, expose the allowlisted
// subset. Narrowing what a view shows must not narrow what it finds.
func TestListMetadata_FilterRunsBeforeAllowlistNarrows(t *testing.T) {
	f := &fakeSSM{
		describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
			return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
				md("/team-alpha/uat/db", 1, ssmtypes.ParameterTypeSecureString),
			}}, nil
		},
		listTags: func(*ssm.ListTagsForResourceInput) (*ssm.ListTagsForResourceOutput, error) {
			return &ssm.ListTagsForResourceOutput{TagList: []ssmtypes.Tag{
				{Key: aws.String("tenant"), Value: aws.String("team-alpha")},
				{Key: aws.String("environment"), Value: aws.String("production")},
			}}, nil
		},
	}
	p := newProvider(t, f, providers.Config{
		ConfigPathPrefix:     "/team-alpha/uat",
		ConfigTagFilter:      map[string]string{"tenant": "team-alpha"},
		ConfigLabelAllowlist: []string{"environment"},
	})
	got, err := p.ListMetadata(context.Background(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("the allowlist hid the key the filter matches on, so the row was dropped: got %d want 1", len(got))
	}
	if _, leaked := got[0].Labels["tenant"]; leaked {
		t.Fatal("tenant is not in the allowlist and must not be exposed")
	}
	if got[0].Labels["environment"] != "production" {
		t.Fatalf("allowlisted label missing: %v", got[0].Labels)
	}
}

func TestListMetadata_TagFilterDropsNonMatching(t *testing.T) {
	f := &fakeSSM{
		describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
			return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
				md("/team-alpha/uat/db", 1, ssmtypes.ParameterTypeSecureString),
			}}, nil
		},
		listTags: func(*ssm.ListTagsForResourceInput) (*ssm.ListTagsForResourceOutput, error) {
			return &ssm.ListTagsForResourceOutput{TagList: []ssmtypes.Tag{
				{Key: aws.String("tenant"), Value: aws.String("team-beta")},
			}}, nil
		},
	}
	p := newProvider(t, f, providers.Config{
		ConfigPathPrefix: "/team-alpha/uat",
		ConfigTagFilter:  map[string]string{"tenant": "team-alpha"},
	})
	got, err := p.ListMetadata(context.Background(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %d entries, want the non-matching tenant dropped", len(got))
	}
}

// Silently ignoring a selector would report a filtered view that was
// never filtered.
func TestListMetadata_LabelSelectorWithTagsOffIsLoud(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
			md("/team-alpha/uat/db", 1, ssmtypes.ParameterTypeSecureString),
		}}, nil
	}}
	p := newProvider(t, f, nil)
	_, err := p.ListMetadata(context.Background(), providers.ProviderScope{
		LabelSelector: map[string]string{"tenant": "team-alpha"},
	})
	if err == nil || !strings.Contains(err.Error(), ConfigTags) {
		t.Fatalf("got %v want an error naming the %s setting", err, ConfigTags)
	}
}

// --- GetValue ------------------------------------------------------------

func TestGetValue_DecryptsAndReturnsText(t *testing.T) {
	f := &fakeSSM{get: func(in *ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
		if !aws.ToBool(in.WithDecryption) {
			t.Error("GetValue must request decryption, or a SecureString comes back as ciphertext")
		}
		return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{
			Name:    in.Name,
			Value:   aws.String("hunter2"),
			Version: 3,
		}}, nil
	}}
	p := newProvider(t, f, nil)
	got, err := p.GetValue(context.Background(), providers.SecretRef{Name: "db"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if string(got.Bytes) != "hunter2" {
		t.Fatalf("got %q", string(got.Bytes))
	}
	if got.ContentType != textContentType {
		t.Fatalf("ContentType = %q", got.ContentType)
	}
	if n := aws.ToString(f.lastGet.Name); n != "/team-alpha/uat/db" {
		t.Fatalf("resolved name = %q", n)
	}
}

func TestGetValue_VersionPinUsesColonSyntax(t *testing.T) {
	f := &fakeSSM{get: func(in *ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
		return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: aws.String("v")}}, nil
	}}
	p := newProvider(t, f, nil)
	if _, err := p.GetValue(context.Background(), providers.SecretRef{Name: "db", Version: "2"}); err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if n := aws.ToString(f.lastGet.Name); n != "/team-alpha/uat/db:2" {
		t.Fatalf("version pin produced %q, want the name:version form", n)
	}
}

func TestGetValue_NotFound(t *testing.T) {
	f := &fakeSSM{get: func(*ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
		return nil, &ssmtypes.ParameterNotFound{}
	}}
	p := newProvider(t, f, nil)
	_, err := p.GetValue(context.Background(), providers.SecretRef{Name: "db"})
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("got %v want providers.ErrNotFound", err)
	}
}

func TestGetValue_OtherErrorIsNotMistakenForNotFound(t *testing.T) {
	boom := errors.New("throttled")
	f := &fakeSSM{get: func(*ssm.GetParameterInput) (*ssm.GetParameterOutput, error) { return nil, boom }}
	p := newProvider(t, f, nil)
	_, err := p.GetValue(context.Background(), providers.SecretRef{Name: "db"})
	if errors.Is(err, providers.ErrNotFound) {
		t.Fatal("a transient failure must not be reported as ErrNotFound")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("got %v want the underlying error wrapped", err)
	}
}

// --- PutValue: the plaintext question -----------------------------------

func TestPutValue_NewParameterIsSecureString(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{}, nil // not found: new parameter
	}}
	p := newProvider(t, f, nil)
	v, err := p.PutValue(context.Background(), providers.SecretRef{Name: "db"},
		providers.SecretValue{Bytes: []byte("hunter2")}, providers.PutOptions{})
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if f.lastPut.Type != ssmtypes.ParameterTypeSecureString {
		t.Fatalf("new parameter written as %q, want SecureString", f.lastPut.Type)
	}
	if !aws.ToBool(f.lastPut.Overwrite) {
		t.Fatal("Overwrite should be set")
	}
	if v.ID != "1" {
		t.Fatalf("version ID = %q", v.ID)
	}
}

// AWS will not change a parameter's type on overwrite, so writing to an
// existing String leaves the secret readable to anyone with
// ssm:GetParameter. This is the Parameter Store shape of core#32.
func TestPutValue_RefusesExistingPlaintextParameter(t *testing.T) {
	for _, typ := range []ssmtypes.ParameterType{ssmtypes.ParameterTypeString, ssmtypes.ParameterTypeStringList} {
		t.Run(string(typ), func(t *testing.T) {
			f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
				return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
					md("/team-alpha/uat/db", 1, typ),
				}}, nil
			}}
			p := newProvider(t, f, nil)
			_, err := p.PutValue(context.Background(), providers.SecretRef{Name: "db"},
				providers.SecretValue{Bytes: []byte("hunter2")}, providers.PutOptions{})
			if !errors.Is(err, ErrPlaintextParameter) {
				t.Fatalf("got %v want ErrPlaintextParameter", err)
			}
			if f.called("PutParameter") {
				t.Fatal("refused write must not reach PutParameter")
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("error leaked the value: %v", err)
			}
		})
	}
}

func TestPutValue_AllowPlaintextOptsIn(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
			md("/team-alpha/uat/db", 1, ssmtypes.ParameterTypeString),
		}}, nil
	}}
	p := newProvider(t, f, providers.Config{
		ConfigPathPrefix:     "/team-alpha/uat",
		ConfigAllowPlaintext: true,
	})
	if _, err := p.PutValue(context.Background(), providers.SecretRef{Name: "db"},
		providers.SecretValue{Bytes: []byte("hunter2")}, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue with allowPlaintext: %v", err)
	}
	if !f.called("PutParameter") {
		t.Fatal("allowPlaintext should let the write through")
	}
}

func TestPutValue_ExistingSecureStringIsFine(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
			md("/team-alpha/uat/db", 4, ssmtypes.ParameterTypeSecureString),
		}}, nil
	}}
	f.put = func(*ssm.PutParameterInput) (*ssm.PutParameterOutput, error) {
		return &ssm.PutParameterOutput{Version: 5}, nil
	}
	p := newProvider(t, f, nil)
	v, err := p.PutValue(context.Background(), providers.SecretRef{Name: "db"},
		providers.SecretValue{Bytes: []byte("hunter2")}, providers.PutOptions{})
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if v.ID != "5" {
		t.Fatalf("version ID = %q want 5", v.ID)
	}
}

// Parameter Store has no binary field. Storing non-UTF-8 would mangle
// it, so it is refused instead.
func TestPutValue_RefusesNonUTF8(t *testing.T) {
	f := &fakeSSM{}
	p := newProvider(t, f, nil)
	_, err := p.PutValue(context.Background(), providers.SecretRef{Name: "db"},
		providers.SecretValue{Bytes: []byte{0xff, 0xfe, 0x00}}, providers.PutOptions{})
	if !errors.Is(err, ErrNotText) {
		t.Fatalf("got %v want ErrNotText", err)
	}
	if f.called("PutParameter") || f.called("DescribeParameters") {
		t.Fatal("a value that cannot be stored should be refused before any API call")
	}
}

// AWS refuses Tags together with Overwrite=true, so sending both would
// fail every write to an existing parameter.
func TestPutValue_SendsNoTagsWithOverwrite(t *testing.T) {
	f := &fakeSSM{describe: func(*ssm.DescribeParametersInput) (*ssm.DescribeParametersOutput, error) {
		return &ssm.DescribeParametersOutput{}, nil
	}}
	p := newProvider(t, f, nil)
	if _, err := p.PutValue(context.Background(), providers.SecretRef{Name: "db"},
		providers.SecretValue{Bytes: []byte("x")},
		providers.PutOptions{Labels: map[string]string{"tenant": "team-alpha"}}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if len(f.lastPut.Tags) != 0 {
		t.Fatalf("Tags sent with Overwrite=true; AWS refuses that combination: %v", f.lastPut.Tags)
	}
}

func TestPutValue_RefusesOutsidePrefixBeforeAnyCall(t *testing.T) {
	f := &fakeSSM{}
	p := newProvider(t, f, nil)
	_, err := p.PutValue(context.Background(), providers.SecretRef{Name: "/team-beta/uat/db"},
		providers.SecretValue{Bytes: []byte("x")}, providers.PutOptions{})
	if !errors.Is(err, ErrOutsidePrefix) {
		t.Fatalf("got %v want ErrOutsidePrefix", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("refused ref reached the API: %v", f.calls)
	}
}

// --- config parsing ------------------------------------------------------

func TestParseConfig_Tier(t *testing.T) {
	for _, c := range []struct {
		in   string
		want ssmtypes.ParameterTier
		ok   bool
	}{
		{"", ssmtypes.ParameterTierStandard, true},
		{"Standard", ssmtypes.ParameterTierStandard, true},
		{"advanced", ssmtypes.ParameterTierAdvanced, true},
		{"Intelligent-Tiering", ssmtypes.ParameterTierIntelligentTiering, true},
		{"cheap", "", false},
	} {
		t.Run(c.in, func(t *testing.T) {
			set, err := parseConfig(providers.Config{
				ConfigPathPrefix: "/team-alpha/uat",
				ConfigTier:       c.in,
			})
			if c.ok {
				if err != nil {
					t.Fatalf("tier %q: %v", c.in, err)
				}
				if set.tier != c.want {
					t.Fatalf("tier %q => %q want %q", c.in, set.tier, c.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), ConfigTier) {
				t.Fatalf("tier %q: got %v want a config error naming the key", c.in, err)
			}
		})
	}
}

// A typo in chart values must not leave an opt-in quietly off.
func TestParseConfig_BadBoolIsLoud(t *testing.T) {
	for _, key := range []string{ConfigRecursive, ConfigTags, ConfigAllowPlaintext} {
		t.Run(key, func(t *testing.T) {
			_, err := parseConfig(providers.Config{
				ConfigPathPrefix: "/team-alpha/uat",
				key:              "yes-please",
			})
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("%s: got %v want a bool error naming the key", key, err)
			}
		})
	}
}

func TestParseConfig_BadTagFilterIsLoud(t *testing.T) {
	_, err := parseConfig(providers.Config{
		ConfigPathPrefix: "/team-alpha/uat",
		ConfigTagFilter:  map[string]any{"tenant": 7},
	})
	if err == nil || !strings.Contains(err.Error(), "must be a string") {
		t.Fatalf("got %v want a type error", err)
	}
}

func TestNew_RegionRequired(t *testing.T) {
	_, err := New(context.Background(), providers.Config{ConfigPathPrefix: "/team-alpha/uat"})
	if err == nil || !strings.Contains(err.Error(), ConfigRegion+" is required") {
		t.Fatalf("got %v want region-required error", err)
	}
}
