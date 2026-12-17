package azurekeyvault

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/secrets-bridge/core/providers"
)

// vaultHost is a placeholder vault used to build object identifiers in
// fixtures. Nothing in these tests reaches the network.
const vaultHost = "https://example-vault.vault.azure.net"

// fakeClient implements keyVaultClient with hand-set responses, so tests
// exercise the adapter without hitting Azure.
//
// Note for the next contributor: the two list calls return azcore's
// concrete *runtime.Pager[T], whose fields are unexported, so the Pager
// itself cannot be mocked. The supported way to inject canned pages is
// runtime.NewPager with a runtime.PagingHandler built by hand — see
// pagerOf below. Do not try to construct a runtime.Pager literal.
type fakeClient struct {
	versionPages []azsecrets.ListSecretPropertiesVersionsResponse
	versionsErr  error
	listPages    []azsecrets.ListSecretPropertiesResponse
	listErr      error
	getResp      azsecrets.GetSecretResponse
	getErr       error
	setResp      azsecrets.SetSecretResponse
	setErr       error

	getCalls       int
	setCalls       int
	lastGetName    string
	lastGetVersion string
	lastGetOptions *azsecrets.GetSecretOptions
	lastSetName    string
	lastSetParams  azsecrets.SetSecretParameters
	lastVersionsOf string
}

func (f *fakeClient) GetSecret(_ context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	f.getCalls++
	f.lastGetName, f.lastGetVersion, f.lastGetOptions = name, version, options
	return f.getResp, f.getErr
}

func (f *fakeClient) SetSecret(_ context.Context, name string, parameters azsecrets.SetSecretParameters, _ *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	f.setCalls++
	f.lastSetName, f.lastSetParams = name, parameters
	return f.setResp, f.setErr
}

func (f *fakeClient) NewListSecretPropertiesPager(_ *azsecrets.ListSecretPropertiesOptions) *runtime.Pager[azsecrets.ListSecretPropertiesResponse] {
	return pagerOf(f.listPages, f.listErr)
}

func (f *fakeClient) NewListSecretPropertiesVersionsPager(name string, _ *azsecrets.ListSecretPropertiesVersionsOptions) *runtime.Pager[azsecrets.ListSecretPropertiesVersionsResponse] {
	f.lastVersionsOf = name
	return pagerOf(f.versionPages, f.versionsErr)
}

// pagerOf builds a real azcore pager over canned pages. More reports
// whether another page is left; Fetcher hands them out in order and
// returns a zero page once they run out, so an empty fixture behaves like
// an empty result rather than panicking.
func pagerOf[T any](pages []T, err error) *runtime.Pager[T] {
	idx := 0
	return runtime.NewPager(runtime.PagingHandler[T]{
		More: func(T) bool { return idx < len(pages) },
		Fetcher: func(_ context.Context, _ *T) (T, error) {
			var zero T
			if err != nil {
				return zero, err
			}
			if idx >= len(pages) {
				return zero, nil
			}
			page := pages[idx]
			idx++
			return page, nil
		},
	})
}

func newTestProvider(c *fakeClient) *Provider { return &Provider{client: c} }

func ptr[T any](v T) *T { return &v }

func secretID(name, version string) *azsecrets.ID {
	id := azsecrets.ID(vaultHost + "/secrets/" + name)
	if version != "" {
		id = azsecrets.ID(vaultHost + "/secrets/" + name + "/" + version)
	}
	return &id
}

// responseError builds the error azcore returns for an HTTP failure.
func responseError(status int, code string) error {
	return &azcore.ResponseError{StatusCode: status, ErrorCode: code}
}

func versionsPage(props ...*azsecrets.SecretProperties) azsecrets.ListSecretPropertiesVersionsResponse {
	return azsecrets.ListSecretPropertiesVersionsResponse{
		SecretPropertiesListResult: azsecrets.SecretPropertiesListResult{Value: props},
	}
}

func listPage(props ...*azsecrets.SecretProperties) azsecrets.ListSecretPropertiesResponse {
	return azsecrets.ListSecretPropertiesResponse{
		SecretPropertiesListResult: azsecrets.SecretPropertiesListResult{Value: props},
	}
}

func TestRegister(t *testing.T) {
	r := providers.NewRegistry()
	Register(r)
	kinds := r.Kinds()
	if len(kinds) != 1 || kinds[0] != Kind {
		t.Fatalf("Register: expected one kind %q, got %v", Kind, kinds)
	}
	if Kind != "azure-kv" {
		t.Fatalf("Kind = %q, want azure-kv: the api's provider_type CHECK constraint accepts that exact string", Kind)
	}
}

func TestGetMetadata_PicksNewestVersionAcrossPages(t *testing.T) {
	older := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	newer := older.Add(48 * time.Hour)
	fc := &fakeClient{
		versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(&azsecrets.SecretProperties{
				ID:         secretID("db-password", "v-old"),
				Attributes: &azsecrets.SecretAttributes{Created: &older, Updated: &older},
				Tags:       map[string]*string{"Environment": ptr("uat")},
			}),
			versionsPage(&azsecrets.SecretProperties{
				ID:          secretID("db-password", "v-new"),
				ContentType: ptr("text/plain"),
				Attributes:  &azsecrets.SecretAttributes{Created: &newer, Updated: &newer},
				Tags:        map[string]*string{"Environment": ptr("uat"), "Team": ptr("alpha")},
			}),
		},
	}
	p := newTestProvider(fc)
	ref := providers.SecretRef{Provider: Kind, Name: "db-password"}

	got, err := p.GetMetadata(t.Context(), ref)
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if fc.lastVersionsOf != "db-password" {
		t.Fatalf("versions pager built for %q, want db-password", fc.lastVersionsOf)
	}
	if got.Version.ID != "v-new" {
		t.Fatalf("Version.ID = %q, want v-new (max Attributes.Created)", got.Version.ID)
	}
	if !got.CreatedAt.Equal(newer) || !got.UpdatedAt.Equal(newer) {
		t.Fatalf("timestamps = %v / %v, want %v", got.CreatedAt, got.UpdatedAt, newer)
	}
	if got.Labels["Environment"] != "uat" || got.Labels["Team"] != "alpha" {
		t.Fatalf("Labels = %v, want the tags of the newest version", got.Labels)
	}
	if got.ContentType != "text/plain" {
		t.Fatalf("ContentType = %q, want text/plain", got.ContentType)
	}
	if got.Checksum != "" {
		t.Fatal("Checksum must stay empty: no Key Vault metadata response carries a " +
			"content hash, and the agent is the one that fills this after GetValue.")
	}
}

func TestGetMetadata_PinnedVersionSelectsThatVersion(t *testing.T) {
	older := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	newer := older.Add(time.Hour)
	fc := &fakeClient{
		versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(
				&azsecrets.SecretProperties{ID: secretID("db-password", "v-old"), Attributes: &azsecrets.SecretAttributes{Created: &older}},
				&azsecrets.SecretProperties{ID: secretID("db-password", "v-new"), Attributes: &azsecrets.SecretAttributes{Created: &newer}},
			),
		},
	}
	p := newTestProvider(fc)

	got, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "db-password", Version: "v-old"})
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if got.Version.ID != "v-old" {
		t.Fatalf("Version.ID = %q, want the pinned v-old", got.Version.ID)
	}
	if !got.CreatedAt.Equal(older) {
		t.Fatalf("CreatedAt = %v, want the pinned version's %v", got.CreatedAt, older)
	}
}

func TestGetMetadata_NotFoundMapping(t *testing.T) {
	cases := map[string]*fakeClient{
		// The service 404s a name that was never created.
		"404 response error": {versionsErr: responseError(http.StatusNotFound, errorCodeSecretNotFound)},
		// ErrorCode alone, in case azcore could not read a status.
		"SecretNotFound code only": {versionsErr: responseError(0, errorCodeSecretNotFound)},
		// An empty page means the same thing and is mapped by hand.
		"empty version list": {},
		"page with no usable entries": {versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(nil, &azsecrets.SecretProperties{}),
		}},
		// A pinned version that no longer exists.
		"pinned version absent": {versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(&azsecrets.SecretProperties{ID: secretID("db-password", "v-other")}),
		}},
	}
	for name, fc := range cases {
		t.Run(name, func(t *testing.T) {
			ref := providers.SecretRef{Provider: Kind, Name: "db-password"}
			if name == "pinned version absent" {
				ref.Version = "v-missing"
			}
			_, err := newTestProvider(fc).GetMetadata(t.Context(), ref)
			if !errors.Is(err, providers.ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestGetMetadata_PropagatesOtherErrors(t *testing.T) {
	boom := responseError(http.StatusForbidden, "Forbidden")
	_, err := newTestProvider(&fakeClient{versionsErr: boom}).GetMetadata(
		t.Context(), providers.SecretRef{Provider: Kind, Name: "db-password"})
	if errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("a 403 must not be classified as not-found: %v", err)
	}
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want it to wrap the service error", err)
	}
}

func TestGetMetadata_RejectsHierarchicalName(t *testing.T) {
	fc := &fakeClient{}
	_, err := newTestProvider(fc).GetMetadata(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "team-alpha/uat/db"})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("err = %v, want ErrInvalidName", err)
	}
	if fc.lastVersionsOf != "" {
		t.Fatal("a request was made for a name Key Vault cannot hold")
	}
}

// TestMetadataReadsNeverTouchValues is the invariant that keeps a
// list-only control plane honest: neither metadata call may reach
// GetSecret.
func TestMetadataReadsNeverTouchValues(t *testing.T) {
	created := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	fc := &fakeClient{
		versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(&azsecrets.SecretProperties{
				ID:         secretID("db-password", "v1"),
				Attributes: &azsecrets.SecretAttributes{Created: &created},
			}),
		},
		listPages: []azsecrets.ListSecretPropertiesResponse{
			listPage(&azsecrets.SecretProperties{ID: secretID("db-password", "")}),
		},
		// If anything read a value, it would come back from here.
		getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: ptr("hunter2")}},
	}
	p := newTestProvider(fc)

	if _, err := p.GetMetadata(t.Context(), providers.SecretRef{Provider: Kind, Name: "db-password"}); err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if _, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind}); err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if fc.getCalls != 0 {
		t.Fatalf("GetSecret called %d times from the metadata plane; it must never be reached from GetMetadata or ListMetadata", fc.getCalls)
	}
}

func TestListMetadata_Paginates(t *testing.T) {
	fc := &fakeClient{
		listPages: []azsecrets.ListSecretPropertiesResponse{
			listPage(
				&azsecrets.SecretProperties{ID: secretID("alpha-uat-db", "")},
				&azsecrets.SecretProperties{ID: secretID("alpha-uat-api", "")},
			),
			listPage(&azsecrets.SecretProperties{ID: secretID("beta-uat-db", "")}),
		},
	}
	p := newTestProvider(fc)

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Provider: Kind})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	want := []string{"alpha-uat-db", "alpha-uat-api", "beta-uat-db"}
	if names := refNames(got); !equalStrings(names, want) {
		t.Fatalf("names = %v, want %v across both pages", names, want)
	}
	for i, m := range got {
		if m.Ref.Provider != Kind {
			t.Errorf("entry[%d].Ref.Provider = %q, want %q", i, m.Ref.Provider, Kind)
		}
		if m.Version.ID != "" {
			t.Errorf("entry[%d].Version.ID = %q, want empty: Get Secrets returns base identifiers with no version", i, m.Version.ID)
		}
		if m.Checksum != "" {
			t.Errorf("entry[%d].Checksum = %q, want empty", i, m.Checksum)
		}
	}
}

func TestListMetadata_PropagatesError(t *testing.T) {
	boom := responseError(http.StatusTooManyRequests, "Throttled")
	_, err := newTestProvider(&fakeClient{listErr: boom}).ListMetadata(t.Context(), providers.ProviderScope{})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want it to wrap the service error", err)
	}
}

// listFixture returns one page with four secrets: three operator-managed
// and one certificate-backed.
func listFixture() []azsecrets.ListSecretPropertiesResponse {
	return []azsecrets.ListSecretPropertiesResponse{
		listPage(
			&azsecrets.SecretProperties{
				ID: secretID("alpha-uat-db", ""),
				Tags: map[string]*string{
					"EnvironmentName": ptr("tenant-a-uat"),
					"Project":         ptr("alpha"),
				},
			},
			&azsecrets.SecretProperties{
				ID: secretID("alpha-prod-db", ""),
				Tags: map[string]*string{
					"EnvironmentName": ptr("tenant-a-prod"),
					"Project":         ptr("alpha"),
				},
			},
			&azsecrets.SecretProperties{
				ID: secretID("beta-uat-db", ""),
				Tags: map[string]*string{
					"EnvironmentName": ptr("tenant-a-uat"),
					"Project":         ptr("beta"),
				},
			},
			&azsecrets.SecretProperties{
				ID:      secretID("tls-cert-backing", ""),
				Managed: ptr(true),
			},
		),
	}
}

func TestListMetadata_SkipsCertificateBackedSecretsByDefault(t *testing.T) {
	p := newTestProvider(&fakeClient{listPages: listFixture()})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	for _, m := range got {
		if m.Ref.Name == "tls-cert-backing" {
			t.Fatalf("a Managed (certificate-backed) secret leaked into the catalog: %v", refNames(got))
		}
	}
	if len(got) != 3 {
		t.Fatalf("expected the 3 operator-managed rows, got %v", refNames(got))
	}
}

func TestListMetadata_IncludeManagedReturnsCertificateBackedSecrets(t *testing.T) {
	p := &Provider{client: &fakeClient{listPages: listFixture()}, includeManaged: true}

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("includeManaged → expected 4 rows, got %v", refNames(got))
	}
}

func TestListMetadata_TagFilterDropsNonMatchingRows(t *testing.T) {
	p := &Provider{
		client:    &fakeClient{listPages: listFixture()},
		tagFilter: map[string]string{"EnvironmentName": "tenant-a-uat"},
	}

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 UAT rows, got %v", refNames(got))
	}
	for _, m := range got {
		if m.Labels["EnvironmentName"] != "tenant-a-uat" {
			t.Errorf("leaked non-UAT row %q", m.Ref.Name)
		}
	}
}

func TestListMetadata_ScopeLabelSelectorANDsWithTagFilter(t *testing.T) {
	p := &Provider{
		client:    &fakeClient{listPages: listFixture()},
		tagFilter: map[string]string{"EnvironmentName": "tenant-a-uat"},
	}

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		LabelSelector: map[string]string{"Project": "beta"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 || got[0].Ref.Name != "beta-uat-db" {
		t.Fatalf("AND of tagFilter+LabelSelector should leave only beta-uat-db, got %v", refNames(got))
	}
}

func TestListMetadata_ScopeIsAClientSideNamePrefix(t *testing.T) {
	p := newTestProvider(&fakeClient{listPages: listFixture()})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Scope: "alpha-"})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("prefix alpha- should leave 2 rows, got %v", refNames(got))
	}
	for _, m := range got {
		if m.Ref.Scope != "alpha-" {
			t.Errorf("entry %q carries Scope %q, want the requested scope", m.Ref.Name, m.Ref.Scope)
		}
	}
}

// TestListMetadata_AllowlistNarrowsLabelsAfterFiltering pins the ordering
// that matters: filters see every tag, Labels expose only allowlisted
// keys. If the allowlist were applied first, the tagFilter below would
// drop the row and a deployment that narrowed its catalog view would
// silently lose secrets.
func TestListMetadata_AllowlistNarrowsLabelsAfterFiltering(t *testing.T) {
	fc := &fakeClient{listPages: []azsecrets.ListSecretPropertiesResponse{
		listPage(&azsecrets.SecretProperties{
			ID: secretID("alpha-uat-db", ""),
			Tags: map[string]*string{
				"Environment": ptr("uat"),
				"OwnerNote":   ptr("rotate-with-the-on-call-runbook"),
				"Empty":       nil,
			},
		}),
	}}
	p := &Provider{
		client:         fc,
		tagFilter:      map[string]string{"OwnerNote": "rotate-with-the-on-call-runbook"},
		labelAllowlist: map[string]struct{}{"Environment": {}},
	}

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("the row must still match a filter on a non-allowlisted tag, got %v", refNames(got))
	}
	if _, present := got[0].Labels["OwnerNote"]; present {
		t.Fatalf("a non-allowlisted tag key crossed into Labels: %v", got[0].Labels)
	}
	if got[0].Labels["Environment"] != "uat" {
		t.Fatalf("Labels = %v, want the allowlisted key only", got[0].Labels)
	}
}

// TestListMetadata_SkipsUnparseableIdentifiers guards the reason this
// package parses object identifiers itself: azsecrets.ID's Name and
// Version helpers dereference the parse result without a nil check and
// panic on an identifier that is empty or shaped differently.
func TestListMetadata_SkipsUnparseableIdentifiers(t *testing.T) {
	empty := azsecrets.ID("")
	notAURL := azsecrets.ID("://not a url")
	aKey := azsecrets.ID(vaultHost + "/keys/signing-key/abc")
	vaultOnly := azsecrets.ID(vaultHost)
	fc := &fakeClient{listPages: []azsecrets.ListSecretPropertiesResponse{
		listPage(
			&azsecrets.SecretProperties{ID: &empty},
			&azsecrets.SecretProperties{ID: &notAURL},
			&azsecrets.SecretProperties{ID: &aKey},
			&azsecrets.SecretProperties{ID: &vaultOnly},
			&azsecrets.SecretProperties{ID: nil},
			&azsecrets.SecretProperties{ID: secretID("alpha-uat-db", "")},
		),
	}}

	got, err := newTestProvider(fc).ListMetadata(t.Context(), providers.ProviderScope{})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 || got[0].Ref.Name != "alpha-uat-db" {
		t.Fatalf("only the one real secret identifier should survive, got %v", refNames(got))
	}
}

func TestParseSecretID(t *testing.T) {
	cases := []struct {
		id          string
		wantName    string
		wantVersion string
		wantOK      bool
	}{
		{vaultHost + "/secrets/db-password/0123456789abcdef", "db-password", "0123456789abcdef", true},
		{vaultHost + "/secrets/db-password", "db-password", "", true},
		{vaultHost + "/secrets/db-password/", "db-password", "", true},
		{vaultHost + "/keys/signing-key/abc", "", "", false},
		{vaultHost + "/secrets/", "", "", false},
		{vaultHost, "", "", false},
		{"", "", "", false},
		{"://not a url", "", "", false},
	}
	for _, c := range cases {
		id := azsecrets.ID(c.id)
		name, version, ok := parseSecretID(&id)
		if ok != c.wantOK || name != c.wantName || version != c.wantVersion {
			t.Errorf("parseSecretID(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.id, name, version, ok, c.wantName, c.wantVersion, c.wantOK)
		}
	}
	if _, _, ok := parseSecretID(nil); ok {
		t.Error("parseSecretID(nil) reported ok")
	}
}

func TestGetValue_Text(t *testing.T) {
	fc := &fakeClient{getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{
		ID:          secretID("db-password", "v1"),
		Value:       ptr("super-token"),
		ContentType: ptr("application/json"),
	}}}
	p := newTestProvider(fc)

	val, err := p.GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "db-password", Version: "v1"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if string(val.Bytes) != "super-token" {
		t.Fatalf("bytes = %q", val.Bytes)
	}
	if val.ContentType != "application/json" {
		t.Fatalf("ContentType = %q, want the stored content type", val.ContentType)
	}
	// Version pin propagated — important for reproducible reads during sync.
	if fc.lastGetName != "db-password" || fc.lastGetVersion != "v1" {
		t.Fatalf("GetSecret(%q, %q), want (db-password, v1)", fc.lastGetName, fc.lastGetVersion)
	}
	// OutContentType converts certificate formats and must stay nil.
	if fc.lastGetOptions != nil {
		t.Fatalf("GetSecretOptions = %+v, want nil", fc.lastGetOptions)
	}
}

func TestGetValue_EmptyVersionReadsLatest(t *testing.T) {
	fc := &fakeClient{getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: ptr("v")}}}
	if _, err := newTestProvider(fc).GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "db-password"}); err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if fc.lastGetVersion != "" {
		t.Fatalf("version = %q, want the empty string that selects the latest version", fc.lastGetVersion)
	}
}

func TestGetValue_DefaultsContentTypeToText(t *testing.T) {
	fc := &fakeClient{getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: ptr("plain")}}}
	val, err := newTestProvider(fc).GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "db-password"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if val.ContentType != textContentType {
		t.Fatalf("ContentType = %q, want %q", val.ContentType, textContentType)
	}
}

func TestGetValue_NotFound(t *testing.T) {
	cases := map[string]*fakeClient{
		"404": {getErr: responseError(http.StatusNotFound, errorCodeSecretNotFound)},
		// A response with no value member means the same thing.
		"no value member": {},
	}
	for name, fc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newTestProvider(fc).GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "gone"})
			if !errors.Is(err, providers.ErrNotFound) {
				t.Fatalf("err = %v, want ErrNotFound", err)
			}
		})
	}
}

// TestValueRoundTripsThroughBase64Wrap covers the text-versus-binary
// behaviour: Key Vault stores values as strings, so non-UTF-8 bytes can
// only survive as a declared base64 wrap, and GetValue must unwrap what
// PutValue wrapped. Without the symmetry a sync loop would re-encode an
// already-encoded value on every pass.
func TestValueRoundTripsThroughBase64Wrap(t *testing.T) {
	raw := []byte{0x00, 0xff, 0x42, 0xfe}
	setFake := &fakeClient{setResp: azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: secretID("db-blob", "v1")}}}
	p := &Provider{client: setFake, allowBinary: true}

	if _, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "db-blob"},
		providers.SecretValue{Bytes: raw},
		providers.PutOptions{},
	); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	stored := derefString(setFake.lastSetParams.Value)
	if stored != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("stored value is not the base64 wrap of the input")
	}
	if ct := derefString(setFake.lastSetParams.ContentType); ct != binaryContentType {
		t.Fatalf("contentType = %q, want the declared marker %q so other readers can tell", ct, binaryContentType)
	}

	getFake := &fakeClient{getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{
		Value:       &stored,
		ContentType: ptr(binaryContentType),
	}}}
	val, err := newTestProvider(getFake).GetValue(t.Context(), providers.SecretRef{Provider: Kind, Name: "db-blob"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if string(val.Bytes) != string(raw) {
		t.Fatalf("round trip lost the bytes: got %v want %v", val.Bytes, raw)
	}
	if val.ContentType != binaryInnerContentType {
		t.Fatalf("ContentType = %q, want %q", val.ContentType, binaryInnerContentType)
	}
}

func TestPutValue_RefusesNonUTF8ByDefault(t *testing.T) {
	fc := &fakeClient{}
	_, err := newTestProvider(fc).PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "db-blob"},
		providers.SecretValue{Bytes: []byte{0xff, 0xfe}},
		providers.PutOptions{},
	)
	if !errors.Is(err, errNotText) {
		t.Fatalf("err = %v, want errNotText", err)
	}
	if fc.setCalls != 0 {
		t.Fatal("a write was attempted after refusing a non-UTF-8 value")
	}
}

func TestPutValue_TextWritesValueTagsAndContentType(t *testing.T) {
	created := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	fc := &fakeClient{setResp: azsecrets.SetSecretResponse{Secret: azsecrets.Secret{
		ID:         secretID("db-password", "0123456789abcdef"),
		Attributes: &azsecrets.SecretAttributes{Created: &created},
		// SetSecret echoes the value back; the connector must not read it.
		Value: ptr("hunter2"),
	}}}
	p := newTestProvider(fc)

	ver, err := p.PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "db-password"},
		providers.SecretValue{Bytes: []byte("hunter2"), ContentType: "text/plain"},
		providers.PutOptions{Labels: map[string]string{"Environment": "uat"}},
	)
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if ver.ID != "0123456789abcdef" {
		t.Fatalf("Version.ID = %q, want the version segment of the returned identifier", ver.ID)
	}
	if !ver.CreatedAt.Equal(created) {
		t.Fatalf("Version.CreatedAt = %v, want %v", ver.CreatedAt, created)
	}
	if fc.lastSetName != "db-password" {
		t.Fatalf("SetSecret name = %q", fc.lastSetName)
	}
	if got := derefString(fc.lastSetParams.Value); got != "hunter2" {
		t.Fatalf("stored value = %q", got)
	}
	if got := derefString(fc.lastSetParams.ContentType); got != "text/plain" {
		t.Fatalf("contentType = %q", got)
	}
	tag, ok := fc.lastSetParams.Tags["Environment"]
	if !ok || tag == nil || *tag != "uat" {
		t.Fatalf("Tags = %v, want the labels propagated", fc.lastSetParams.Tags)
	}
}

// TestPutValue_OneCallCoversCreateAndUpdate pins that there is no
// create fallback: SetSecret creates a new version of an existing name
// and creates the secret when it is absent.
func TestPutValue_OneCallCoversCreateAndUpdate(t *testing.T) {
	fc := &fakeClient{setResp: azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: secretID("db-password", "v1")}}}
	if _, err := newTestProvider(fc).PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "db-password"},
		providers.SecretValue{Bytes: []byte("x")},
		providers.PutOptions{},
	); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if fc.setCalls != 1 {
		t.Fatalf("SetSecret called %d times, want exactly 1", fc.setCalls)
	}
	if fc.getCalls != 0 {
		t.Fatalf("GetSecret called %d times during a write; Key Vault needs no probe read", fc.getCalls)
	}
}

func TestPutValue_RefusesIfMatch(t *testing.T) {
	fc := &fakeClient{}
	_, err := newTestProvider(fc).PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "db-password"},
		providers.SecretValue{Bytes: []byte("x")},
		providers.PutOptions{IfMatch: "v1"},
	)
	if !errors.Is(err, ErrIfMatchUnsupported) {
		t.Fatalf("err = %v, want ErrIfMatchUnsupported: Set Secret has no If-Match and this connector does not fake it", err)
	}
	if fc.setCalls != 0 {
		t.Fatal("a write was attempted despite an unsupported IfMatch")
	}
}

func TestPutValue_RefusesOversizeValue(t *testing.T) {
	fc := &fakeClient{}
	_, err := newTestProvider(fc).PutValue(t.Context(),
		providers.SecretRef{Provider: Kind, Name: "db-password"},
		providers.SecretValue{Bytes: []byte(strings.Repeat("a", maxValueBytes+1))},
		providers.PutOptions{},
	)
	if !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("err = %v, want ErrValueTooLarge", err)
	}
	if fc.setCalls != 0 {
		t.Fatal("an oversize write was sent to the service")
	}
}

func TestPutValue_RefusesInvalidNames(t *testing.T) {
	cases := map[string]string{
		"hierarchical":   "team-alpha/uat/db",
		"underscore":     "db_password",
		"dot":            "db.password",
		"empty":          "",
		"too long":       strings.Repeat("a", maxNameLen+1),
		"non-ascii":      "contraseña",
		"path traversal": "../other-vault-secret",
	}
	for name, secretName := range cases {
		t.Run(name, func(t *testing.T) {
			fc := &fakeClient{}
			_, err := newTestProvider(fc).PutValue(t.Context(),
				providers.SecretRef{Provider: Kind, Name: secretName},
				providers.SecretValue{Bytes: []byte("x")},
				providers.PutOptions{},
			)
			if !errors.Is(err, ErrInvalidName) {
				t.Fatalf("err = %v, want ErrInvalidName", err)
			}
			if fc.setCalls != 0 {
				t.Fatal("a write was attempted for a name Key Vault cannot hold")
			}
		})
	}
}

func TestValidateName_AcceptsLegalNames(t *testing.T) {
	for _, name := range []string{"a", "db-password", "ALPHA-uat-db-01", strings.Repeat("a", maxNameLen)} {
		if err := validateName(name); err != nil {
			t.Errorf("validateName(%q) = %v, want nil", name, err)
		}
	}
}

// TestErrorsNeverCarryTheValue is the regression guard for the hard rule:
// an error may name the ref and the operation, never the payload. Every
// failure path that has a value in hand is exercised with a canary, and
// the canary must not appear in the message.
func TestErrorsNeverCarryTheValue(t *testing.T) {
	const canary = "hunter2-the-actual-prod-password"
	ref := providers.SecretRef{Provider: Kind, Name: "db-password"}
	serviceErr := errors.New("Set Secret rejected the request")

	cases := map[string]func() error{
		"service error on write": func() error {
			_, err := newTestProvider(&fakeClient{setErr: serviceErr}).PutValue(t.Context(),
				ref, providers.SecretValue{Bytes: []byte(canary)}, providers.PutOptions{})
			return err
		},
		"service error on read": func() error {
			_, err := newTestProvider(&fakeClient{
				getErr:  serviceErr,
				getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: ptr(canary)}},
			}).GetValue(t.Context(), ref)
			return err
		},
		"non-UTF-8 refusal": func() error {
			_, err := newTestProvider(&fakeClient{}).PutValue(t.Context(),
				ref, providers.SecretValue{Bytes: append([]byte(canary), 0xff)}, providers.PutOptions{})
			return err
		},
		"oversize refusal": func() error {
			big := strings.Repeat(canary, (maxValueBytes/len(canary))+1)
			_, err := newTestProvider(&fakeClient{}).PutValue(t.Context(),
				ref, providers.SecretValue{Bytes: []byte(big)}, providers.PutOptions{})
			return err
		},
		"IfMatch refusal": func() error {
			_, err := newTestProvider(&fakeClient{}).PutValue(t.Context(),
				ref, providers.SecretValue{Bytes: []byte(canary)}, providers.PutOptions{IfMatch: "v1"})
			return err
		},
		"invalid name refusal": func() error {
			_, err := newTestProvider(&fakeClient{}).PutValue(t.Context(),
				providers.SecretRef{Provider: Kind, Name: "team-alpha/uat/db"},
				providers.SecretValue{Bytes: []byte(canary)}, providers.PutOptions{})
			return err
		},
		"base64 marker over a value that is not base64": func() error {
			_, err := newTestProvider(&fakeClient{getResp: azsecrets.GetSecretResponse{Secret: azsecrets.Secret{
				Value:       ptr(canary + " !!not base64!!"),
				ContentType: ptr(binaryContentType),
			}}}).GetValue(t.Context(), ref)
			return err
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			err := run()
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("the error carries the secret value: %q", err.Error())
			}
			if !strings.Contains(err.Error(), ref.Name) && !strings.Contains(err.Error(), "team-alpha") {
				t.Fatalf("the error should name the ref: %q", err.Error())
			}
		})
	}
}

func TestNew_RefusesCredentialMaterialInConfig(t *testing.T) {
	for _, key := range refusedConfigKeys {
		t.Run(key, func(t *testing.T) {
			_, err := New(t.Context(), providers.Config{
				ConfigVaultURL: vaultHost,
				key:            "whatever-the-caller-sent",
			})
			if !errors.Is(err, ErrCredentialInConfig) {
				t.Fatalf("err = %v, want ErrCredentialInConfig", err)
			}
			if strings.Contains(err.Error(), "whatever-the-caller-sent") {
				t.Fatalf("the error echoes the credential: %q", err.Error())
			}
		})
	}
}

func TestNew_ValidatesVaultURL(t *testing.T) {
	cases := map[string]providers.Config{
		"missing":    {},
		"empty":      {ConfigVaultURL: ""},
		"plain http": {ConfigVaultURL: "http://example-vault.vault.azure.net"},
		"no host":    {ConfigVaultURL: "https:///secrets"},
		"not a url":  {ConfigVaultURL: "://example-vault"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(t.Context(), cfg); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestNew_RejectsUnsupportedAuthMethod(t *testing.T) {
	_, err := New(t.Context(), providers.Config{
		ConfigVaultURL:   vaultHost,
		ConfigAuthMethod: "sso",
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("err = %v, want an unsupported-auth-method error", err)
	}
}

func TestNew_RejectsBadConfigShapes(t *testing.T) {
	cases := map[string]providers.Config{
		"tagFilter value":      {ConfigVaultURL: vaultHost, ConfigTagFilter: map[string]any{"k": 42}},
		"tagFilter outer type": {ConfigVaultURL: vaultHost, ConfigTagFilter: []string{"k", "v"}},
		"allowlist element":    {ConfigVaultURL: vaultHost, ConfigLabelAllowlist: []any{42}},
		"allowlist outer type": {ConfigVaultURL: vaultHost, ConfigLabelAllowlist: "Environment"},
		"includeManaged":       {ConfigVaultURL: vaultHost, ConfigIncludeManaged: "sure"},
		"allowBinary":          {ConfigVaultURL: vaultHost, ConfigAllowBinary: 1},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(t.Context(), cfg); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestReadBool(t *testing.T) {
	cases := []struct {
		in      any
		want    bool
		wantErr bool
	}{
		{nil, false, false},
		{true, true, false},
		{false, false, false},
		{"true", true, false},
		{"", false, false},
		{"1", true, false},
		{"maybe", false, true},
		{42, false, true},
	}
	for _, c := range cases {
		got, err := readBool(c.in, ConfigAllowBinary)
		if (err != nil) != c.wantErr {
			t.Errorf("readBool(%v) error = %v, wantErr %v", c.in, err, c.wantErr)
			continue
		}
		if got != c.want {
			t.Errorf("readBool(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsBase64ContentType(t *testing.T) {
	for _, ct := range []string{
		binaryContentType,
		"Application/Octet-Stream;Base64",
		"application/octet-stream; base64",
	} {
		if !isBase64ContentType(ct) {
			t.Errorf("isBase64ContentType(%q) = false, want true", ct)
		}
	}
	for _, ct := range []string{"", "text/plain", binaryInnerContentType, "application/json"} {
		if isBase64ContentType(ct) {
			t.Errorf("isBase64ContentType(%q) = true, want false", ct)
		}
	}
}

func TestIsNotFound(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"404":                 {responseError(http.StatusNotFound, errorCodeSecretNotFound), true},
		"404 without a code":  {responseError(http.StatusNotFound, ""), true},
		"code without status": {responseError(0, errorCodeSecretNotFound), true},
		"403":                 {responseError(http.StatusForbidden, "Forbidden"), false},
		"409 soft deleted":    {responseError(http.StatusConflict, "Conflict"), false},
		"plain error":         {errors.New("boom"), false},
		"nil":                 {nil, false},
	}
	for name, c := range cases {
		if got := isNotFound(c.err); got != c.want {
			t.Errorf("%s: isNotFound = %v, want %v", name, got, c.want)
		}
	}
}

func refNames(in []providers.SecretMetadata) []string {
	out := make([]string, len(in))
	for i, m := range in {
		out[i] = m.Ref.Name
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- #42: a write with no labels must not drop the previous tags -------

// Key Vault stores tags per version and SetSecret creates one, so an
// omitted Tags does not inherit. PutOptions says nil leaves labels
// unchanged, which means the connector has to send them again.
func TestPutValue_NilLabelsCarriesTagsForward(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	c := &fakeClient{
		versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(&azsecrets.SecretProperties{
				ID:         secretID("db-password", "v1"),
				Attributes: &azsecrets.SecretAttributes{Created: &created},
				Tags:       map[string]*string{"owner": ptr("team-alpha"), "tier": ptr("prod")},
			}),
		},
		setResp: azsecrets.SetSecretResponse{
			Secret: azsecrets.Secret{ID: secretID("db-password", "v2")},
		},
	}
	p := newTestProvider(c)

	if _, err := p.PutValue(t.Context(), providers.SecretRef{Name: "db-password"},
		providers.SecretValue{Bytes: []byte("hunter2")}, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}

	got := c.lastSetParams.Tags
	if len(got) != 2 {
		t.Fatalf("the new version was written with %d tags, want the previous version's 2 carried forward", len(got))
	}
	if got["owner"] == nil || *got["owner"] != "team-alpha" {
		t.Fatalf("owner tag not carried forward: %v", got)
	}
	if got["tier"] == nil || *got["tier"] != "prod" {
		t.Fatalf("tier tag not carried forward: %v", got)
	}
	// The lookup must be metadata-only; there is no reason for a tag
	// read to pull a value into memory.
	if c.getCalls != 0 {
		t.Fatalf("carrying tags forward called GetSecret %d times; the versions pager returns no value", c.getCalls)
	}
}

// The newest version is the one whose tags represent "current".
func TestPutValue_CarriesTagsFromNewestVersion(t *testing.T) {
	older := time.Now().Add(-2 * time.Hour)
	newer := time.Now().Add(-time.Hour)
	c := &fakeClient{
		versionPages: []azsecrets.ListSecretPropertiesVersionsResponse{
			versionsPage(
				&azsecrets.SecretProperties{
					ID:         secretID("db-password", "v-old"),
					Attributes: &azsecrets.SecretAttributes{Created: &older},
					Tags:       map[string]*string{"owner": ptr("stale")},
				},
				&azsecrets.SecretProperties{
					ID:         secretID("db-password", "v-new"),
					Attributes: &azsecrets.SecretAttributes{Created: &newer},
					Tags:       map[string]*string{"owner": ptr("current")},
				},
			),
		},
		setResp: azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: secretID("db-password", "v3")}},
	}
	p := newTestProvider(c)

	if _, err := p.PutValue(t.Context(), providers.SecretRef{Name: "db-password"},
		providers.SecretValue{Bytes: []byte("x")}, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if v := c.lastSetParams.Tags["owner"]; v == nil || *v != "current" {
		t.Fatalf("carried tags from the wrong version: %v", c.lastSetParams.Tags)
	}
}

// Explicit labels replace, and must not trigger the carry-forward read.
func TestPutValue_ExplicitLabelsReplaceWithoutALookup(t *testing.T) {
	c := &fakeClient{
		setResp: azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: secretID("db-password", "v2")}},
	}
	p := newTestProvider(c)

	if _, err := p.PutValue(t.Context(), providers.SecretRef{Name: "db-password"},
		providers.SecretValue{Bytes: []byte("x")},
		providers.PutOptions{Labels: map[string]string{"owner": "team-beta"}}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if c.lastVersionsOf != "" {
		t.Fatal("explicit labels should not pay for a tag lookup")
	}
	if v := c.lastSetParams.Tags["owner"]; v == nil || *v != "team-beta" {
		t.Fatalf("explicit tags not sent: %v", c.lastSetParams.Tags)
	}
}

// A secret being created for the first time has nothing to carry, and
// that is not an error.
func TestPutValue_NewSecretNeedsNoCarryForward(t *testing.T) {
	c := &fakeClient{
		versionsErr: responseError(http.StatusNotFound, errorCodeSecretNotFound),
		setResp:     azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: secretID("db-password", "v1")}},
	}
	p := newTestProvider(c)

	if _, err := p.PutValue(t.Context(), providers.SecretRef{Name: "db-password"},
		providers.SecretValue{Bytes: []byte("x")}, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue on a new secret: %v", err)
	}
	if c.setCalls != 1 {
		t.Fatalf("SetSecall calls = %d want 1", c.setCalls)
	}
	if len(c.lastSetParams.Tags) != 0 {
		t.Fatalf("a new secret should carry no tags: %v", c.lastSetParams.Tags)
	}
}

// A lookup failure that is not "not found" must not be swallowed: the
// write would otherwise silently drop tags, which is the bug.
func TestPutValue_CarryForwardFailureIsNotSwallowed(t *testing.T) {
	c := &fakeClient{
		versionsErr: errors.New("throttled"),
		setResp:     azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: secretID("db-password", "v2")}},
	}
	p := newTestProvider(c)

	_, err := p.PutValue(t.Context(), providers.SecretRef{Name: "db-password"},
		providers.SecretValue{Bytes: []byte("x")}, providers.PutOptions{})
	if err == nil {
		t.Fatal("a failed tag lookup must fail the write rather than drop the tags")
	}
	if c.setCalls != 0 {
		t.Fatalf("SetSecret ran %d times after the lookup failed", c.setCalls)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaked the value: %v", err)
	}
}
