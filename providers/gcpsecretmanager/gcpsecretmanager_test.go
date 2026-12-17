package gcpsecretmanager

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	secretmanagerpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	gax "github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/secrets-bridge/core/providers"
)

// canary stands in for a secret value in the tests that prove no error
// message can carry one.
const canary = "hunter2-the-actual-prod-password"

// fakeClient implements gcpSMClient with per-call hooks, so tests
// exercise the adapter without reaching Google. A call with no hook set
// fails loudly: that is what lets the metadata tests assert that
// AccessSecretVersion was never reached.
type fakeClient struct {
	getSecret    func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error)
	getVersion   func(*secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error)
	access       func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error)
	addVersion   func(*secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error)
	createSecret func(*secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error)

	getSecretReqs  []*secretmanagerpb.GetSecretRequest
	getVersionReqs []*secretmanagerpb.GetSecretVersionRequest
	accessReqs     []*secretmanagerpb.AccessSecretVersionRequest
	addReqs        []*secretmanagerpb.AddSecretVersionRequest
	createReqs     []*secretmanagerpb.CreateSecretRequest
}

func (f *fakeClient) GetSecret(_ context.Context, req *secretmanagerpb.GetSecretRequest, _ ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	f.getSecretReqs = append(f.getSecretReqs, req)
	if f.getSecret == nil {
		return nil, errors.New("fake: unexpected GetSecret")
	}
	return f.getSecret(req)
}

func (f *fakeClient) GetSecretVersion(_ context.Context, req *secretmanagerpb.GetSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	f.getVersionReqs = append(f.getVersionReqs, req)
	if f.getVersion == nil {
		return nil, errors.New("fake: unexpected GetSecretVersion")
	}
	return f.getVersion(req)
}

func (f *fakeClient) AccessSecretVersion(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	f.accessReqs = append(f.accessReqs, req)
	if f.access == nil {
		return nil, errors.New("fake: unexpected AccessSecretVersion")
	}
	return f.access(req)
}

func (f *fakeClient) AddSecretVersion(_ context.Context, req *secretmanagerpb.AddSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	f.addReqs = append(f.addReqs, req)
	if f.addVersion == nil {
		return nil, errors.New("fake: unexpected AddSecretVersion")
	}
	return f.addVersion(req)
}

func (f *fakeClient) CreateSecret(_ context.Context, req *secretmanagerpb.CreateSecretRequest, _ ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	f.createReqs = append(f.createReqs, req)
	if f.createSecret == nil {
		return nil, errors.New("fake: unexpected CreateSecret")
	}
	return f.createSecret(req)
}

// fakePager implements the listSecretsPage seam. Pages are keyed by the
// page token the Provider sends back, so the test exercises the real
// token loop rather than a call counter.
type fakePager struct {
	pages [][]*secretmanagerpb.Secret
	err   error
	reqs  []*secretmanagerpb.ListSecretsRequest
}

func (f *fakePager) page(_ context.Context, req *secretmanagerpb.ListSecretsRequest) ([]*secretmanagerpb.Secret, string, error) {
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return nil, "", f.err
	}
	i := 0
	if tok := req.GetPageToken(); tok != "" {
		if _, err := fmt.Sscanf(tok, "page-%d", &i); err != nil {
			return nil, "", fmt.Errorf("fake: bad page token %q", tok)
		}
	}
	if i >= len(f.pages) {
		return nil, "", nil
	}
	next := ""
	if i+1 < len(f.pages) {
		next = fmt.Sprintf("page-%d", i+1)
	}
	return f.pages[i], next, nil
}

func newTestProvider(t *testing.T, c *fakeClient, pager listSecretsPage, cfg providers.Config) *Provider {
	t.Helper()
	if cfg == nil {
		cfg = providers.Config{ConfigProject: "demo-project"}
	}
	set, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	return &Provider{client: c, listPage: pager, set: set}
}

func crcOf(b []byte) int64 { return int64(crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))) }

func notFound() error { return status.Error(codes.NotFound, "requested entity was not found") }

func secretPB(name string, labels, annotations map[string]string, created time.Time) *secretmanagerpb.Secret {
	s := &secretmanagerpb.Secret{Name: name, Labels: labels, Annotations: annotations}
	if !created.IsZero() {
		s.CreateTime = timestamppb.New(created)
	}
	return s
}

func TestRegister(t *testing.T) {
	r := providers.NewRegistry()
	Register(r)
	kinds := r.Kinds()
	if len(kinds) != 1 || kinds[0] != Kind {
		t.Fatalf("Register: expected one kind %q, got %v", Kind, kinds)
	}
}

// TestKindIsStable pins the string the api's provider_type CHECK
// constraint already accepts. Renaming it breaks every stored row.
func TestKindIsStable(t *testing.T) {
	if Kind != "gcp-sm" {
		t.Fatalf("Kind: got %q want gcp-sm", Kind)
	}
}

func TestGetMetadata_Found(t *testing.T) {
	created := time.Now().UTC().Add(-48 * time.Hour).Round(time.Second)
	versionCreated := time.Now().UTC().Add(-time.Hour).Round(time.Second)
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB("projects/demo-project/secrets/app-db",
				map[string]string{"environment": "production"}, nil, created), nil
		},
		getVersion: func(*secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return &secretmanagerpb.SecretVersion{
				Name:       "projects/demo-project/secrets/app-db/versions/7",
				CreateTime: timestamppb.New(versionCreated),
				State:      secretmanagerpb.SecretVersion_ENABLED,
			}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)
	ref := providers.SecretRef{Provider: Kind, Name: "app-db"}

	got, err := p.GetMetadata(t.Context(), ref)
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if want := "projects/demo-project/secrets/app-db"; fc.getSecretReqs[0].GetName() != want {
		t.Fatalf("GetSecret name: got %q want %q", fc.getSecretReqs[0].GetName(), want)
	}
	if want := "projects/demo-project/secrets/app-db/versions/latest"; fc.getVersionReqs[0].GetName() != want {
		t.Fatalf("GetSecretVersion name: got %q want %q", fc.getVersionReqs[0].GetName(), want)
	}
	if got.Version.ID != "7" {
		t.Fatalf("Version.ID: got %q want 7", got.Version.ID)
	}
	if !got.Version.CreatedAt.Equal(versionCreated) {
		t.Fatalf("Version.CreatedAt: got %v want %v", got.Version.CreatedAt, versionCreated)
	}
	if !got.CreatedAt.Equal(created) {
		t.Fatalf("CreatedAt: got %v want %v", got.CreatedAt, created)
	}
	if !got.UpdatedAt.Equal(versionCreated) {
		t.Fatalf("UpdatedAt: got %v want %v", got.UpdatedAt, versionCreated)
	}
	if got.Labels["environment"] != "production" {
		t.Fatalf("Labels: %v", got.Labels)
	}
	if got.Checksum != "" {
		t.Fatal("Checksum must stay empty: SecretVersion exposes " +
			"clientSpecifiedPayloadChecksum (a bool) but not the crc32c value, " +
			"and the agent is the one that fills this after GetValue.")
	}
	if len(fc.accessReqs) != 0 {
		t.Fatalf("GetMetadata read the value: %d AccessSecretVersion calls", len(fc.accessReqs))
	}
}

func TestGetMetadata_PinnedVersion(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB("projects/demo-project/secrets/app-db", nil, nil, time.Time{}), nil
		},
		getVersion: func(req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return &secretmanagerpb.SecretVersion{Name: req.GetName()}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	got, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db", Version: "3"})
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if want := "projects/demo-project/secrets/app-db/versions/3"; fc.getVersionReqs[0].GetName() != want {
		t.Fatalf("GetSecretVersion name: got %q want %q", fc.getVersionReqs[0].GetName(), want)
	}
	if got.Version.ID != "3" {
		t.Fatalf("Version.ID: got %q want 3", got.Version.ID)
	}
}

func TestGetMetadata_NotFound(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return nil, notFound()
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	_, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "missing"})
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("GetMetadata: want ErrNotFound, got %v", err)
	}
	if len(fc.getVersionReqs) != 0 {
		t.Fatal("GetMetadata asked for a version after the secret was not found")
	}
}

// TestGetMetadata_NotFoundThroughWrappedError covers the gapic shape:
// the status is reachable through errors.As, not only on the top error.
func TestGetMetadata_NotFoundThroughWrappedError(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return nil, fmt.Errorf("rpc failed: %w", notFound())
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	_, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "missing"})
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("GetMetadata: want ErrNotFound, got %v", err)
	}
}

// A secret with zero versions answers GetSecret but NotFound on
// versions/latest. The metadata is still real, so it is returned with
// an empty Version rather than mapped to ErrNotFound.
func TestGetMetadata_SecretWithNoVersions(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB("projects/demo-project/secrets/fresh", map[string]string{"team": "alpha"}, nil, time.Now().UTC()), nil
		},
		getVersion: func(*secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return nil, notFound()
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	got, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "fresh"})
	if err != nil {
		t.Fatalf("GetMetadata on a versionless secret: %v", err)
	}
	if got.Version.ID != "" {
		t.Fatalf("Version.ID: got %q want empty", got.Version.ID)
	}
	if got.Labels["team"] != "alpha" {
		t.Fatalf("Labels: %v", got.Labels)
	}
	if !got.UpdatedAt.IsZero() {
		t.Fatalf("UpdatedAt: got %v want zero", got.UpdatedAt)
	}
}

// A pinned version that does not resolve is a real not-found: the ref
// names something that does not exist.
func TestGetMetadata_PinnedVersionNotFound(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB("projects/demo-project/secrets/app-db", nil, nil, time.Time{}), nil
		},
		getVersion: func(*secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return nil, notFound()
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	_, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db", Version: "99"})
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("GetMetadata: want ErrNotFound for a pinned version, got %v", err)
	}
}

// A non-NotFound failure must not be mis-classified as not-found. The
// status returned for a DISABLED or DESTROYED version is undocumented,
// so it has to surface as the provider's own error.
func TestGetMetadata_OtherErrorIsNotNotFound(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(*secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB("projects/demo-project/secrets/app-db", nil, nil, time.Time{}), nil
		},
		getVersion: func(*secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return nil, status.Error(codes.FailedPrecondition, "version is disabled")
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	_, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
	if err == nil {
		t.Fatal("GetMetadata: want an error")
	}
	if errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("a FailedPrecondition was mapped to ErrNotFound: %v", err)
	}
}

func TestGetMetadata_RegionalResourceNames(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(req *secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB(req.GetName(), nil, nil, time.Time{}), nil
		},
		getVersion: func(req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return &secretmanagerpb.SecretVersion{Name: req.GetName()}, nil
		},
	}
	p := newTestProvider(t, fc, nil, providers.Config{
		ConfigProject:  "demo-project",
		ConfigLocation: "europe-west1",
	})

	if _, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"}); err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	want := "projects/demo-project/locations/europe-west1/secrets/app-db"
	if fc.getSecretReqs[0].GetName() != want {
		t.Fatalf("regional name: got %q want %q", fc.getSecretReqs[0].GetName(), want)
	}
}

// Scope overrides config.project so one Provider can serve refs in
// several projects.
func TestGetMetadata_ScopeOverridesConfigProject(t *testing.T) {
	fc := &fakeClient{
		getSecret: func(req *secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			return secretPB(req.GetName(), nil, nil, time.Time{}), nil
		},
		getVersion: func(req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return &secretmanagerpb.SecretVersion{Name: req.GetName()}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	ref := providers.SecretRef{Provider: Kind, Scope: "other-project", Name: "app-db"}
	if _, err := p.GetMetadata(t.Context(), ref); err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if want := "projects/other-project/secrets/app-db"; fc.getSecretReqs[0].GetName() != want {
		t.Fatalf("name: got %q want %q", fc.getSecretReqs[0].GetName(), want)
	}
}

func TestGetMetadata_MissingProject(t *testing.T) {
	fc := &fakeClient{}
	p := newTestProvider(t, fc, nil, providers.Config{})

	_, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
	if !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("GetMetadata without a project: want ErrInvalidScope, got %v", err)
	}
	if len(fc.getSecretReqs) != 0 {
		t.Fatal("a ref with no project reached the API")
	}
}

// Secret Manager has no path separator, so a name with "/" is refused
// before any request leaves the process.
func TestInvalidName_RefusedOnEveryMethod(t *testing.T) {
	names := []string{"/team-alpha/staging/api-key", "team-alpha/staging/db", "", strings.Repeat("a", maxSecretIDLength+1), "app db", "app.db"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			fc := &fakeClient{}
			p := newTestProvider(t, fc, (&fakePager{}).page, nil)
			ref := providers.SecretRef{Provider: Kind, Name: name}

			if _, err := p.GetMetadata(t.Context(), ref); !errors.Is(err, ErrInvalidName) {
				t.Errorf("GetMetadata: want ErrInvalidName, got %v", err)
			}
			if _, err := p.GetValue(t.Context(), ref); !errors.Is(err, ErrInvalidName) {
				t.Errorf("GetValue: want ErrInvalidName, got %v", err)
			}
			_, err := p.PutValue(t.Context(), ref, providers.SecretValue{Bytes: []byte("x")}, providers.PutOptions{})
			if !errors.Is(err, ErrInvalidName) {
				t.Errorf("PutValue: want ErrInvalidName, got %v", err)
			}
			if n := len(fc.getSecretReqs) + len(fc.accessReqs) + len(fc.addReqs) + len(fc.createReqs); n != 0 {
				t.Errorf("an invalid name reached the API in %d calls", n)
			}
		})
	}
}

func TestListMetadata_PaginatesAndMapsLabels(t *testing.T) {
	created := time.Now().UTC().Round(time.Second)
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{
		{
			secretPB("projects/demo-project/secrets/one", map[string]string{"team": "alpha"}, nil, created),
			secretPB("projects/demo-project/secrets/two", map[string]string{"team": "alpha"}, nil, created),
		},
		{secretPB("projects/demo-project/secrets/three", map[string]string{"team": "alpha"}, nil, created)},
		{secretPB("projects/demo-project/secrets/four", nil, nil, created)},
	}}
	fc := &fakeClient{}
	p := newTestProvider(t, fc, pager.page, nil)

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("ListMetadata: got %d entries want 4", len(got))
	}
	if len(pager.reqs) != 3 {
		t.Fatalf("pages fetched: got %d want 3", len(pager.reqs))
	}
	if pager.reqs[0].GetPageToken() != "" || pager.reqs[1].GetPageToken() != "page-1" || pager.reqs[2].GetPageToken() != "page-2" {
		t.Fatalf("page tokens not threaded: %q %q %q",
			pager.reqs[0].GetPageToken(), pager.reqs[1].GetPageToken(), pager.reqs[2].GetPageToken())
	}
	if pager.reqs[0].GetParent() != "projects/demo-project" {
		t.Fatalf("parent: got %q", pager.reqs[0].GetParent())
	}
	if pager.reqs[0].GetPageSize() != listPageSize {
		t.Fatalf("page size: got %d want %d", pager.reqs[0].GetPageSize(), listPageSize)
	}
	if got[0].Ref.Name != "one" || got[0].Ref.Scope != "demo-project" || got[0].Ref.Provider != Kind {
		t.Fatalf("ref: %+v", got[0].Ref)
	}
	if got[0].Labels["team"] != "alpha" {
		t.Fatalf("labels: %v", got[0].Labels)
	}
	if got[0].Version.ID != "" {
		t.Fatal("ListMetadata must leave Version empty: ListSecrets returns no " +
			"version pointer and filling it would cost one GetSecretVersion per row.")
	}
	if got[0].Checksum != "" {
		t.Fatalf("Checksum: got %q want empty", got[0].Checksum)
	}
	if len(fc.accessReqs) != 0 {
		t.Fatalf("ListMetadata read values: %d AccessSecretVersion calls", len(fc.accessReqs))
	}
}

func TestListMetadata_PushesSelectorIntoServerFilter(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/one",
			map[string]string{"environment": "production", "team": "alpha"}, nil, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:     "demo-project",
		ConfigLabelFilter: map[string]string{"team": "alpha"},
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		Provider:      Kind,
		LabelSelector: map[string]string{"environment": "production"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("entries: got %d want 1", len(got))
	}
	want := `labels.environment="production" AND labels.team="alpha"`
	if pager.reqs[0].GetFilter() != want {
		t.Fatalf("filter: got %q want %q", pager.reqs[0].GetFilter(), want)
	}
}

// The server-side filter is an optimisation; the instance-level filter
// and the selector are applied again to whatever comes back.
func TestListMetadata_PostFilterIsAuthoritative(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/mine", map[string]string{"team": "alpha"}, nil, time.Time{}),
		secretPB("projects/demo-project/secrets/theirs", map[string]string{"team": "beta"}, nil, time.Time{}),
		secretPB("projects/demo-project/secrets/untagged", nil, nil, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:     "demo-project",
		ConfigLabelFilter: map[string]string{"team": "alpha"},
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 || got[0].Ref.Name != "mine" {
		for _, m := range got {
			t.Logf("returned %q with team=%q", m.Ref.Name, m.Labels["team"])
		}
		t.Fatalf("instance labelFilter not enforced after the list: got %d entries", len(got))
	}
}

func TestListMetadata_SelectorNotMatchedIsDropped(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/one", map[string]string{"environment": "staging"}, nil, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, nil)

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		Provider:      Kind,
		LabelSelector: map[string]string{"environment": "production"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("entries: got %d want 0", len(got))
	}
}

func TestListMetadata_Error(t *testing.T) {
	pager := &fakePager{err: status.Error(codes.PermissionDenied, "caller lacks secretmanager.secrets.list")}
	p := newTestProvider(t, &fakeClient{}, pager.page, nil)

	_, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind})
	if err == nil {
		t.Fatal("ListMetadata: want an error")
	}
	if errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("a PermissionDenied was mapped to ErrNotFound: %v", err)
	}
}

func TestLabels_AnnotationsOptInAndAllowlist(t *testing.T) {
	labels := map[string]string{"environment": "production"}
	annotations := map[string]string{"owner-notes": "rotate quarterly", "internal-ticket-id": "OPS-41"}

	cases := []struct {
		name   string
		cfg    providers.Config
		want   map[string]string
		absent []string
	}{
		{
			name:   "annotations stay out by default",
			cfg:    providers.Config{ConfigProject: "demo-project"},
			want:   map[string]string{"environment": "production"},
			absent: []string{"owner-notes", "internal-ticket-id"},
		},
		{
			name: "annotations opt-in",
			cfg:  providers.Config{ConfigProject: "demo-project", ConfigAnnotations: true},
			want: map[string]string{"environment": "production", "owner-notes": "rotate quarterly", "internal-ticket-id": "OPS-41"},
		},
		{
			name: "allowlist drops the key, not just the value",
			cfg: providers.Config{
				ConfigProject:        "demo-project",
				ConfigAnnotations:    true,
				ConfigLabelAllowlist: []string{"environment", "owner-notes"},
			},
			want:   map[string]string{"environment": "production", "owner-notes": "rotate quarterly"},
			absent: []string{"internal-ticket-id"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeClient{
				getSecret: func(req *secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
					return secretPB(req.GetName(), labels, annotations, time.Time{}), nil
				},
				getVersion: func(req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
					return &secretmanagerpb.SecretVersion{Name: req.GetName()}, nil
				},
			}
			p := newTestProvider(t, fc, nil, tc.cfg)

			md, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
			if err != nil {
				t.Fatalf("GetMetadata: %v", err)
			}
			for k, v := range tc.want {
				if md.Labels[k] != v {
					t.Errorf("Labels[%q]: got %q want %q (all: %v)", k, md.Labels[k], v, md.Labels)
				}
			}
			for _, k := range tc.absent {
				if _, leaked := md.Labels[k]; leaked {
					t.Errorf("key %q crossed into Labels: %v", k, md.Labels)
				}
			}
		})
	}
}

// Enabling annotations turns off selector pushdown, because an
// annotation key cannot be expressed as a labels.k filter term. The
// post-list filter still decides the result.
func TestListMetadata_AnnotationsDisableServerFilter(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/one", nil, map[string]string{"owner-notes": "keep"}, time.Time{}),
		secretPB("projects/demo-project/secrets/two", nil, map[string]string{"owner-notes": "drop"}, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:     "demo-project",
		ConfigAnnotations: true,
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		Provider:      Kind,
		LabelSelector: map[string]string{"owner-notes": "keep"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if pager.reqs[0].GetFilter() != "" {
		t.Fatalf("filter: got %q want empty when annotations are enabled", pager.reqs[0].GetFilter())
	}
	if len(got) != 1 || got[0].Ref.Name != "one" {
		t.Fatalf("post-filter did not apply: %d entries", len(got))
	}
}

// A selector value that cannot be embedded in the filter grammar falls
// back to the post-filter instead of being quoted into the query.
func TestServerFilter_UnsafeInputSkipsPushdown(t *testing.T) {
	p := newTestProvider(t, &fakeClient{}, nil, nil)
	cases := map[string]map[string]string{
		"quote in value":     {"environment": `prod" OR labels.x="y`},
		"space in key":       {"my key": "prod"},
		"backslash in value": {"environment": `prod\`},
	}
	for name, selector := range cases {
		t.Run(name, func(t *testing.T) {
			if f := p.serverFilter(selector); f != "" {
				t.Fatalf("serverFilter: got %q want empty", f)
			}
		})
	}
}

func TestServerFilter_ContradictionSkipsPushdown(t *testing.T) {
	p := newTestProvider(t, &fakeClient{}, nil, providers.Config{
		ConfigProject:     "demo-project",
		ConfigLabelFilter: map[string]string{"environment": "production"},
	})
	if f := p.serverFilter(map[string]string{"environment": "staging"}); f != "" {
		t.Fatalf("serverFilter: got %q want empty for a contradiction", f)
	}
}

func TestGetValue_VerifiesChecksum(t *testing.T) {
	data := []byte(canary)
	crc := crcOf(data)
	fc := &fakeClient{
		access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Name:    "projects/demo-project/secrets/app-db/versions/7",
				Payload: &secretmanagerpb.SecretPayload{Data: data, DataCrc32C: &crc},
			}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	got, err := p.GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if string(got.Bytes) != canary {
		t.Fatal("GetValue returned the wrong bytes")
	}
	if got.ContentType != textContentType {
		t.Fatalf("ContentType: got %q want %q", got.ContentType, textContentType)
	}
	if want := "projects/demo-project/secrets/app-db/versions/latest"; fc.accessReqs[0].GetName() != want {
		t.Fatalf("access name: got %q want %q", fc.accessReqs[0].GetName(), want)
	}
}

func TestGetValue_PinnedVersion(t *testing.T) {
	fc := &fakeClient{
		access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{Data: []byte("v3")},
			}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	if _, err := p.GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db", Version: "3"}); err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if want := "projects/demo-project/secrets/app-db/versions/3"; fc.accessReqs[0].GetName() != want {
		t.Fatalf("access name: got %q want %q", fc.accessReqs[0].GetName(), want)
	}
}

func TestGetValue_ChecksumMismatch(t *testing.T) {
	wrong := crcOf([]byte("something else"))
	fc := &fakeClient{
		access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{Data: []byte(canary), DataCrc32C: &wrong},
			}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	got, err := p.GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("GetValue: want ErrChecksumMismatch, got %v", err)
	}
	if len(got.Bytes) != 0 {
		t.Fatal("GetValue returned bytes that failed their checksum")
	}
}

func TestGetValue_NotFound(t *testing.T) {
	fc := &fakeClient{
		access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return nil, notFound()
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	_, err := p.GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "missing"})
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("GetValue: want ErrNotFound, got %v", err)
	}
}

func TestPutValue_AddsVersion(t *testing.T) {
	created := time.Now().UTC().Round(time.Second)
	fc := &fakeClient{
		addVersion: func(req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			return &secretmanagerpb.SecretVersion{
				Name:       req.GetParent() + "/versions/8",
				CreateTime: timestamppb.New(created),
			}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	ver, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "app-db"},
		providers.SecretValue{Bytes: []byte(canary), ContentType: "text/plain"},
		providers.PutOptions{})
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if ver.ID != "8" {
		t.Fatalf("version: got %q want 8", ver.ID)
	}
	if !ver.CreatedAt.Equal(created) {
		t.Fatalf("CreatedAt: got %v want %v", ver.CreatedAt, created)
	}
	if want := "projects/demo-project/secrets/app-db"; fc.addReqs[0].GetParent() != want {
		t.Fatalf("parent: got %q want %q", fc.addReqs[0].GetParent(), want)
	}
	if string(fc.addReqs[0].GetPayload().GetData()) != canary {
		t.Fatal("PutValue sent the wrong bytes")
	}
	if got := fc.addReqs[0].GetPayload().DataCrc32C; got == nil || *got != crcOf([]byte(canary)) {
		t.Fatalf("DataCrc32C: got %v want %d", got, crcOf([]byte(canary)))
	}
	if len(fc.createReqs) != 0 {
		t.Fatal("PutValue created a secret that already existed")
	}
}

func TestPutValue_CreatesOnNotFound(t *testing.T) {
	calls := 0
	fc := &fakeClient{
		addVersion: func(req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			calls++
			if calls == 1 {
				return nil, notFound()
			}
			return &secretmanagerpb.SecretVersion{Name: req.GetParent() + "/versions/1"}, nil
		},
		createSecret: func(req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			return &secretmanagerpb.Secret{Name: req.GetParent() + "/secrets/" + req.GetSecretId()}, nil
		},
	}
	p := newTestProvider(t, fc, nil, nil)

	ver, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "app-db"},
		providers.SecretValue{Bytes: []byte("first")},
		providers.PutOptions{Labels: map[string]string{"environment": "production"}})
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if ver.ID != "1" {
		t.Fatalf("version: got %q want 1", ver.ID)
	}
	if len(fc.createReqs) != 1 {
		t.Fatalf("CreateSecret calls: got %d want 1", len(fc.createReqs))
	}
	create := fc.createReqs[0]
	if create.GetParent() != "projects/demo-project" || create.GetSecretId() != "app-db" {
		t.Fatalf("create request: parent=%q secretId=%q", create.GetParent(), create.GetSecretId())
	}
	if create.GetSecret().GetLabels()["environment"] != "production" {
		t.Fatalf("create labels: %v", create.GetSecret().GetLabels())
	}
	if create.GetSecret().GetReplication().GetAutomatic() == nil {
		t.Fatalf("create replication: want automatic, got %v", create.GetSecret().GetReplication())
	}
	if calls != 2 {
		t.Fatalf("AddSecretVersion calls: got %d want 2 (create does not accept a payload)", calls)
	}
	if ver.CreatedAt.IsZero() {
		t.Fatal("CreatedAt should fall back to now when the response carries no create time")
	}
}

func TestPutValue_UserManagedReplication(t *testing.T) {
	calls := 0
	fc := &fakeClient{
		addVersion: func(req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			calls++
			if calls == 1 {
				return nil, notFound()
			}
			return &secretmanagerpb.SecretVersion{Name: req.GetParent() + "/versions/1"}, nil
		},
		createSecret: func(req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			return &secretmanagerpb.Secret{Name: req.GetSecretId()}, nil
		},
	}
	p := newTestProvider(t, fc, nil, providers.Config{
		ConfigProject:          "demo-project",
		ConfigReplication:      "user-managed",
		ConfigReplicaLocations: []any{"europe-west1", "europe-west4"},
	})

	if _, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "app-db"},
		providers.SecretValue{Bytes: []byte("first")}, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	replicas := fc.createReqs[0].GetSecret().GetReplication().GetUserManaged().GetReplicas()
	if len(replicas) != 2 || replicas[0].GetLocation() != "europe-west1" || replicas[1].GetLocation() != "europe-west4" {
		t.Fatalf("replicas: %v", replicas)
	}
}

// The regional service rejects a replication policy, and its resource
// names carry a locations segment.
func TestPutValue_RegionalOmitsReplication(t *testing.T) {
	calls := 0
	fc := &fakeClient{
		addVersion: func(req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			calls++
			if calls == 1 {
				return nil, notFound()
			}
			return &secretmanagerpb.SecretVersion{Name: req.GetParent() + "/versions/1"}, nil
		},
		createSecret: func(req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
			return &secretmanagerpb.Secret{Name: req.GetSecretId()}, nil
		},
	}
	p := newTestProvider(t, fc, nil, providers.Config{
		ConfigProject:  "demo-project",
		ConfigLocation: "europe-west1",
	})

	if _, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "app-db"},
		providers.SecretValue{Bytes: []byte("first")}, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if rep := fc.createReqs[0].GetSecret().GetReplication(); rep != nil {
		t.Fatalf("regional create carried a replication policy: %v", rep)
	}
	if want := "projects/demo-project/locations/europe-west1"; fc.createReqs[0].GetParent() != want {
		t.Fatalf("parent: got %q want %q", fc.createReqs[0].GetParent(), want)
	}
	if want := "projects/demo-project/locations/europe-west1/secrets/app-db"; fc.addReqs[0].GetParent() != want {
		t.Fatalf("add parent: got %q want %q", fc.addReqs[0].GetParent(), want)
	}
}

// AddSecretVersion has no etag or precondition field, so an IfMatch is
// refused rather than silently dropped.
func TestPutValue_IfMatchRefused(t *testing.T) {
	fc := &fakeClient{}
	p := newTestProvider(t, fc, nil, nil)

	_, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "app-db"},
		providers.SecretValue{Bytes: []byte(canary)},
		providers.PutOptions{IfMatch: "7"})
	if !errors.Is(err, ErrIfMatchUnsupported) {
		t.Fatalf("PutValue: want ErrIfMatchUnsupported, got %v", err)
	}
	if len(fc.addReqs)+len(fc.createReqs) != 0 {
		t.Fatal("a refused IfMatch still wrote to the provider")
	}
}

func TestPutValue_TooLarge(t *testing.T) {
	fc := &fakeClient{}
	p := newTestProvider(t, fc, nil, nil)
	big := append([]byte(canary), make([]byte, maxPayloadBytes)...)

	_, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "app-db"},
		providers.SecretValue{Bytes: big}, providers.PutOptions{})
	if !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("PutValue: want ErrValueTooLarge, got %v", err)
	}
	if len(fc.addReqs) != 0 {
		t.Fatal("an oversized payload was sent anyway")
	}
}

// Text and binary take the same path. SecretPayload has one bytes field
// and no discriminator, so there is no second field a write could move
// a value into — the AWS SecretString/SecretBinary flip core#32 fixed
// has no analogue here. Both shapes round-trip byte-for-byte and report
// the same ContentType.
func TestPutValue_TextAndBinaryShareOneField(t *testing.T) {
	cases := []struct {
		name        string
		bytes       []byte
		contentType string
	}{
		{name: "utf-8 text", bytes: []byte("p@ssw0rd-with-ünïcode"), contentType: "text/plain"},
		{name: "json", bytes: []byte(`{"user":"svc","pass":"x"}`), contentType: "application/json"},
		{name: "not valid utf-8", bytes: []byte{0x00, 0xff, 0xfe, 0x01, 0x80}, contentType: ""},
		{name: "empty", bytes: []byte{}, contentType: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stored []byte
			var storedCRC *int64
			fc := &fakeClient{
				addVersion: func(req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
					stored = req.GetPayload().GetData()
					storedCRC = req.GetPayload().DataCrc32C
					return &secretmanagerpb.SecretVersion{Name: req.GetParent() + "/versions/1"}, nil
				},
				access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
					return &secretmanagerpb.AccessSecretVersionResponse{
						Payload: &secretmanagerpb.SecretPayload{Data: stored, DataCrc32C: storedCRC},
					}, nil
				},
			}
			p := newTestProvider(t, fc, nil, nil)
			ref := providers.SecretRef{Provider: Kind, Name: "app-db"}

			if _, err := p.PutValue(t.Context(), ref,
				providers.SecretValue{Bytes: tc.bytes, ContentType: tc.contentType},
				providers.PutOptions{}); err != nil {
				t.Fatalf("PutValue: %v", err)
			}
			if string(stored) != string(tc.bytes) {
				t.Fatal("PutValue did not store the bytes verbatim")
			}
			if storedCRC == nil || *storedCRC != crcOf(tc.bytes) {
				t.Fatalf("DataCrc32C: got %v want %d", storedCRC, crcOf(tc.bytes))
			}

			got, err := p.GetValue(t.Context(), ref)
			if err != nil {
				t.Fatalf("GetValue: %v", err)
			}
			if string(got.Bytes) != string(tc.bytes) {
				t.Fatal("round trip changed the bytes")
			}
			// The bytes decide the reported content type, because
			// awssecretsmanager.fieldFor reads it to pick SecretString
			// or SecretBinary (core#32).
			want := "text/plain"
			if !utf8.Valid(tc.bytes) {
				want = "application/octet-stream"
			}
			if got.ContentType != want {
				t.Fatalf("ContentType: got %q want %q", got.ContentType, want)
			}
		})
	}
}

// Nothing this connector returns as an error may carry a secret value,
// under any fmt verb.
func TestErrorsNeverCarryTheValue(t *testing.T) {
	ref := providers.SecretRef{Provider: Kind, Scope: "demo-project", Name: "app-db"}
	value := providers.SecretValue{Bytes: []byte(canary), ContentType: "text/plain"}
	wrongCRC := crcOf([]byte("different bytes"))

	cases := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{
			name: "GetValue checksum mismatch",
			run: func(t *testing.T) error {
				fc := &fakeClient{access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
					return &secretmanagerpb.AccessSecretVersionResponse{
						Payload: &secretmanagerpb.SecretPayload{Data: []byte(canary), DataCrc32C: &wrongCRC},
					}, nil
				}}
				_, err := newTestProvider(t, fc, nil, nil).GetValue(t.Context(), ref)
				return err
			},
		},
		{
			name: "GetValue rpc failure",
			run: func(t *testing.T) error {
				fc := &fakeClient{access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
					return nil, status.Error(codes.Internal, "backend error")
				}}
				_, err := newTestProvider(t, fc, nil, nil).GetValue(t.Context(), ref)
				return err
			},
		},
		{
			name: "PutValue add failure",
			run: func(t *testing.T) error {
				fc := &fakeClient{addVersion: func(*secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
					return nil, status.Error(codes.ResourceExhausted, "quota exceeded")
				}}
				_, err := newTestProvider(t, fc, nil, nil).PutValue(t.Context(), ref, value, providers.PutOptions{})
				return err
			},
		},
		{
			name: "PutValue create failure",
			run: func(t *testing.T) error {
				fc := &fakeClient{
					addVersion: func(*secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
						return nil, notFound()
					},
					createSecret: func(*secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
						return nil, status.Error(codes.PermissionDenied, "caller lacks secretmanager.secrets.create")
					},
				}
				_, err := newTestProvider(t, fc, nil, nil).PutValue(t.Context(), ref, value, providers.PutOptions{})
				return err
			},
		},
		{
			name: "PutValue retry after create fails",
			run: func(t *testing.T) error {
				fc := &fakeClient{
					addVersion: func(*secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
						return nil, notFound()
					},
					createSecret: func(req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
						return &secretmanagerpb.Secret{Name: req.GetSecretId()}, nil
					},
				}
				_, err := newTestProvider(t, fc, nil, nil).PutValue(t.Context(), ref, value, providers.PutOptions{})
				return err
			},
		},
		{
			name: "PutValue oversized",
			run: func(t *testing.T) error {
				big := []byte(strings.Repeat(canary, (maxPayloadBytes/len(canary))+2))
				_, err := newTestProvider(t, &fakeClient{}, nil, nil).
					PutValue(t.Context(), ref, providers.SecretValue{Bytes: big}, providers.PutOptions{})
				return err
			},
		},
		{
			name: "PutValue IfMatch refused",
			run: func(t *testing.T) error {
				_, err := newTestProvider(t, &fakeClient{}, nil, nil).
					PutValue(t.Context(), ref, value, providers.PutOptions{IfMatch: "7"})
				return err
			},
		},
		{
			// The ref is named in the error on purpose (a name is not
			// a value); the value passed alongside it is not.
			name: "PutValue invalid name",
			run: func(t *testing.T) error {
				bad := providers.SecretRef{Provider: Kind, Scope: "demo-project", Name: "team-alpha/staging/db"}
				_, err := newTestProvider(t, &fakeClient{}, nil, nil).
					PutValue(t.Context(), bad, value, providers.PutOptions{})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(t)
			if err == nil {
				t.Fatal("want an error")
			}
			for _, rendered := range []string{
				err.Error(),
				fmt.Sprint(err),
				fmt.Sprintf("%v", err),
				fmt.Sprintf("%+v", err),
				fmt.Sprintf("%s", err),
				fmt.Sprintf("%q", err),
			} {
				if strings.Contains(rendered, canary) {
					t.Fatalf("the error carried the secret value: %s", rendered)
				}
			}
		})
	}
}

func TestParseConfig_Rejects(t *testing.T) {
	cases := []struct {
		name string
		cfg  providers.Config
	}{
		{name: "unknown replication", cfg: providers.Config{ConfigReplication: "mirrored"}},
		{name: "user-managed without locations", cfg: providers.Config{ConfigReplication: "user-managed"}},
		{name: "bad replica location", cfg: providers.Config{
			ConfigReplication: "user-managed", ConfigReplicaLocations: []string{"Europe_West1"}}},
		{name: "replica locations wrong type", cfg: providers.Config{
			ConfigReplication: "user-managed", ConfigReplicaLocations: "europe-west1"}},
		{name: "project with a slash", cfg: providers.Config{ConfigProject: "demo/project"}},
		{name: "location with a slash", cfg: providers.Config{ConfigProject: "demo-project", ConfigLocation: "eu/west"}},
		{name: "allowlist wrong type", cfg: providers.Config{ConfigLabelAllowlist: map[string]string{"a": "b"}}},
		{name: "allowlist non-string element", cfg: providers.Config{ConfigLabelAllowlist: []any{"ok", 7}}},
		{name: "label filter wrong type", cfg: providers.Config{ConfigLabelFilter: []string{"team=alpha"}}},
		{name: "label filter non-string value", cfg: providers.Config{ConfigLabelFilter: map[string]any{"team": 7}}},
		{name: "annotations wrong type", cfg: providers.Config{ConfigAnnotations: "yes please"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConfig(tc.cfg); err == nil {
				t.Fatalf("parseConfig(%v): want an error", tc.cfg)
			}
		})
	}
}

func TestParseConfig_Defaults(t *testing.T) {
	set, err := parseConfig(providers.Config{ConfigProject: "demo-project"})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if set.replication != replicationAutomatic {
		t.Fatalf("replication: got %q want %q", set.replication, replicationAutomatic)
	}
	if set.endpoint != "" {
		t.Fatalf("endpoint: got %q want empty on the global service", set.endpoint)
	}
	if set.annotations {
		t.Fatal("annotations must be off by default")
	}
	if set.labelAllowlist != nil {
		t.Fatal("labelAllowlist must be nil (copy every key) by default")
	}
}

// Setting a location switches the endpoint to the regional service
// unless an explicit endpoint overrides it.
func TestParseConfig_RegionalEndpoint(t *testing.T) {
	set, err := parseConfig(providers.Config{ConfigProject: "demo-project", ConfigLocation: "europe-west1"})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if want := "secretmanager.europe-west1.rep.googleapis.com:443"; set.endpoint != want {
		t.Fatalf("endpoint: got %q want %q", set.endpoint, want)
	}

	set, err = parseConfig(providers.Config{
		ConfigProject:  "demo-project",
		ConfigLocation: "europe-west1",
		ConfigEndpoint: "localhost:8085",
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if set.endpoint != "localhost:8085" {
		t.Fatalf("endpoint: got %q want the explicit override", set.endpoint)
	}
}

func TestParseConfig_AcceptsJSONShapes(t *testing.T) {
	set, err := parseConfig(providers.Config{
		ConfigProject:        "demo-project",
		ConfigAnnotations:    "true",
		ConfigLabelAllowlist: []any{"environment", "team"},
		ConfigLabelFilter:    map[string]any{"team": "alpha"},
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !set.annotations {
		t.Fatal("annotations: want true from the string form")
	}
	if len(set.labelAllowlist) != 2 {
		t.Fatalf("labelAllowlist: %v", set.labelAllowlist)
	}
	if set.labelFilter["team"] != "alpha" {
		t.Fatalf("labelFilter: %v", set.labelFilter)
	}
}

func TestClose_NoClientIsANoOp(t *testing.T) {
	p := newTestProvider(t, &fakeClient{}, nil, nil)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// Provider must satisfy the interface the registry hands out.
var _ providers.Provider = (*Provider)(nil)

// A text value must not be reported as binary: awssecretsmanager.fieldFor
// reads ContentType to choose SecretString or SecretBinary, so a GCP text
// secret copied to AWS would land in SecretBinary and stop being readable
// by the AWS console and by anything reading SecretString (core#32).
func TestGetValue_TextIsNotReportedAsBinary(t *testing.T) {
	text := []byte(`{"DB_PASSWORD":"hunter2"}`)
	crc := crcOf(text)
	fc := &fakeClient{
		access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{
				Payload: &secretmanagerpb.SecretPayload{Data: text, DataCrc32C: &crc},
			}, nil
		},
	}
	got, err := newTestProvider(t, fc, nil, nil).GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if got.ContentType != textContentType {
		t.Fatalf("ContentType = %q, want %q: anything else sends this text to SecretBinary on AWS", got.ContentType, textContentType)
	}
}

// A response carrying no payload must not panic. In the agent an
// unrecovered panic on the job goroutine takes the whole process down
// instead of failing the one job.
func TestGetValue_NilPayloadDoesNotPanic(t *testing.T) {
	fc := &fakeClient{
		access: func(*secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
			return &secretmanagerpb.AccessSecretVersionResponse{Name: "projects/p/secrets/app-db/versions/1"}, nil
		},
	}
	got, err := newTestProvider(t, fc, nil, nil).GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "app-db"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if len(got.Bytes) != 0 {
		t.Fatalf("Bytes = %q, want empty", got.Bytes)
	}
}

// --- #39: the allowlist must not narrow what a filter can find ----------

// The allowlist used to run first, so a filter keyed on something the
// allowlist hid matched nothing. The server-side pushdown had already
// returned the right row and the client-side pass dropped it, which
// made narrowing a catalog view silently shrink what it could find.
func TestListMetadata_LabelFilterIgnoresAllowlist(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/one",
			map[string]string{"tenant": "team-alpha", "environment": "production"}, nil, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:        "demo-project",
		ConfigLabelFilter:    map[string]string{"tenant": "team-alpha"},
		ConfigLabelAllowlist: []string{"environment"},
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("the allowlist hid the key the filter matches on, dropping the row: got %d want 1", len(got))
	}
	if _, leaked := got[0].Labels["tenant"]; leaked {
		t.Fatal("tenant is outside the allowlist and must not be exposed")
	}
	if got[0].Labels["environment"] != "production" {
		t.Fatalf("allowlisted label missing: %v", got[0].Labels)
	}
}

// Same ordering, for a caller's selector.
func TestListMetadata_ScopeSelectorIgnoresAllowlist(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/one",
			map[string]string{"tenant": "team-alpha", "environment": "production"}, nil, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:        "demo-project",
		ConfigLabelAllowlist: []string{"environment"},
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		Provider:      Kind,
		LabelSelector: map[string]string{"tenant": "team-alpha"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d want 1: a hidden key must still be selectable", len(got))
	}
}

// --- #40: an annotation must not satisfy the tenant boundary ------------

// ConfigLabelFilter is documented as the boundary a misconfigured caller
// cannot enumerate past. A secret with no labels at all used to pass it
// through an annotation of the same name.
func TestListMetadata_AnnotationCannotSatisfyLabelFilter(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		// No labels. Only an annotation that looks like the boundary.
		secretPB("projects/demo-project/secrets/impostor",
			nil, map[string]string{"tenant": "team-alpha"}, time.Time{}),
		secretPB("projects/demo-project/secrets/genuine",
			map[string]string{"tenant": "team-alpha"}, nil, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:     "demo-project",
		ConfigLabelFilter: map[string]string{"tenant": "team-alpha"},
		ConfigAnnotations: true,
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d entries want 1; an annotation satisfied a label-scoped boundary", len(got))
	}
	if got[0].Ref.Name != "genuine" {
		t.Fatalf("wrong secret survived the boundary: %q", got[0].Ref.Name)
	}
}

// The asymmetry is deliberate and worth pinning: the operator-pinned
// boundary is labels only, while a caller's selector may also match an
// annotation, because that is what the caller sees in the catalog.
func TestListMetadata_AnnotationStillSatisfiesScopeSelector(t *testing.T) {
	pager := &fakePager{pages: [][]*secretmanagerpb.Secret{{
		secretPB("projects/demo-project/secrets/one",
			nil, map[string]string{"owner-notes": "keep"}, time.Time{}),
	}}}
	p := newTestProvider(t, &fakeClient{}, pager.page, providers.Config{
		ConfigProject:     "demo-project",
		ConfigAnnotations: true,
	})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		Provider:      Kind,
		LabelSelector: map[string]string{"owner-notes": "keep"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d want 1: a caller's selector should still see annotations", len(got))
	}
}

// --- #41: the endpoint reaches the credential, so validate it -----------

func TestValidateEndpoint(t *testing.T) {
	ok := []string{
		"",
		"secretmanager.googleapis.com:443",
		"secretmanager.europe-west1.rep.googleapis.com:443",
		"https://secretmanager.googleapis.com",
		"https://secretmanager.googleapis.com:443",
		"localhost:8085",
		"https://secretmanager.googleapis.com/",
	}
	for _, e := range ok {
		t.Run("ok/"+e, func(t *testing.T) {
			if err := validateEndpoint(e); err != nil {
				t.Fatalf("validateEndpoint(%q) = %v, want nil", e, err)
			}
		})
	}

	bad := []struct{ in, want string }{
		// Application Default Credentials attach a cloud-platform-scoped
		// bearer token whatever the host, so a plaintext or
		// attacker-named endpoint is a credential-exfil primitive.
		{"http://attacker.example.com", "must be https or a bare host:port"},
		{"gopher://attacker.example.com", "must be https or a bare host:port"},
		{"https://user:pass@attacker.example.com", "must not carry credentials"},
		{"secretmanager.googleapis.com@attacker.example.com", "must not carry credentials"},
		{"https://attacker.example.com/v1/steal", "no path"},
		{"https://", "has no host"},
		{"host:notaport", "invalid port"},
		{"host:0", "invalid port"},
		{"host:70000", "invalid port"},
		{"host name:443", "invalid character"},
	}
	for _, c := range bad {
		t.Run("bad/"+c.in, func(t *testing.T) {
			err := validateEndpoint(c.in)
			if err == nil {
				t.Fatalf("validateEndpoint(%q) = nil, want an error", c.in)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("validateEndpoint(%q) = %v, want an error containing %q", c.in, err, c.want)
			}
		})
	}
}

// The validator has to run from parseConfig, or it protects nothing.
func TestParseConfig_RejectsBadEndpoint(t *testing.T) {
	_, err := parseConfig(providers.Config{
		ConfigProject:  "demo-project",
		ConfigEndpoint: "http://attacker.example.com",
	})
	if err == nil || !strings.Contains(err.Error(), ConfigEndpoint) {
		t.Fatalf("got %v want parseConfig to reject the endpoint", err)
	}
}

// A location derives an endpoint internally; that derived value must
// still pass the validator rather than bypass it.
func TestParseConfig_DerivedRegionalEndpointIsValid(t *testing.T) {
	set, err := parseConfig(providers.Config{
		ConfigProject:  "demo-project",
		ConfigLocation: "europe-west1",
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if set.endpoint != "secretmanager.europe-west1.rep.googleapis.com:443" {
		t.Fatalf("derived endpoint = %q", set.endpoint)
	}
}
