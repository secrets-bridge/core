package kubernetessecret

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secrets-bridge/core/providers"
)

// --- fake API client --------------------------------------------------

// apiCall records one request the Provider made. The Accept header and
// the raw body are kept verbatim: the metadata-only contract and the
// base64-exactly-once contract are both assertions about those bytes.
type apiCall struct {
	method      string
	path        string
	query       url.Values
	accept      string
	contentType string
	body        []byte
}

// fakeAPI implements kubeAPI with canned responses. No test in this
// package opens a socket.
type fakeAPI struct {
	calls   []apiCall
	respond func(c apiCall, n int) (json.RawMessage, error)
}

func (f *fakeAPI) get(_ context.Context, apiPath string, query url.Values, accept string, out any) error {
	return f.record(apiCall{method: http.MethodGet, path: apiPath, query: query, accept: accept}, out)
}

func (f *fakeAPI) post(_ context.Context, apiPath string, query url.Values, body []byte, out any) error {
	return f.record(apiCall{
		method: http.MethodPost, path: apiPath, query: query,
		accept: acceptJSON, contentType: contentTypeJSON, body: body,
	}, out)
}

func (f *fakeAPI) patch(_ context.Context, apiPath string, query url.Values, contentType string, body []byte, out any) error {
	return f.record(apiCall{
		method: http.MethodPatch, path: apiPath, query: query,
		accept: acceptJSON, contentType: contentType, body: body,
	}, out)
}

func (f *fakeAPI) record(c apiCall, out any) error {
	f.calls = append(f.calls, c)
	if f.respond == nil {
		return fmt.Errorf("fakeAPI: unexpected %s %s", c.method, c.path)
	}
	raw, err := f.respond(c, len(f.calls))
	if err != nil {
		return err
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// replies answers each call in order with the given bodies.
func replies(bodies ...string) func(apiCall, int) (json.RawMessage, error) {
	return func(_ apiCall, n int) (json.RawMessage, error) {
		if n > len(bodies) {
			return nil, fmt.Errorf("fakeAPI: call %d has no canned reply", n)
		}
		return json.RawMessage(bodies[n-1]), nil
	}
}

// fails answers every call with err.
func fails(err error) func(apiCall, int) (json.RawMessage, error) {
	return func(apiCall, int) (json.RawMessage, error) { return nil, err }
}

func status(code int, reason string, causes ...statusCause) *statusError {
	return &statusError{Code: code, Reason: reason, Causes: causes}
}

func newTestProvider(f *fakeAPI) *Provider {
	return &Provider{
		api:          f,
		namespace:    "apps",
		fieldManager: defaultFieldManager,
		valueKey:     defaultValueKey,
	}
}

func ref(name string) providers.SecretRef {
	return providers.SecretRef{Provider: Kind, Scope: "apps", Name: name}
}

// metaBody is a PartialObjectMetadata response for one secret.
const metaBody = `{
  "kind": "PartialObjectMetadata",
  "apiVersion": "meta.k8s.io/v1",
  "metadata": {
    "name": "app-db",
    "namespace": "apps",
    "uid": "6f1d0a1e-0000-4000-8000-000000000000",
    "resourceVersion": "84219",
    "creationTimestamp": "2026-03-01T10:00:00Z",
    "labels": {"app": "db", "env": "uat"},
    "managedFields": [
      {"manager": "kubectl", "time": "2026-03-01T10:00:00Z"},
      {"manager": "secrets-bridge", "time": "2026-04-02T09:30:00Z"}
    ]
  }
}`

func TestRegister(t *testing.T) {
	r := providers.NewRegistry()
	Register(r)
	kinds := r.Kinds()
	if len(kinds) != 1 || kinds[0] != Kind {
		t.Fatalf("Register: expected one kind %q, got %v", Kind, kinds)
	}
	if Kind != "kubernetes" {
		t.Fatalf("Kind must stay %q: the control plane's provider_type CHECK constraint accepts that string", "kubernetes")
	}
}

// --- GetMetadata --------------------------------------------------------

func TestGetMetadata_IssuesOneMetadataOnlyRequest(t *testing.T) {
	fc := &fakeAPI{respond: replies(metaBody)}
	p := newTestProvider(fc)

	got, err := p.GetMetadata(t.Context(), ref("app-db"))
	if err != nil {
		t.Fatalf("GetMetadata: %v", err)
	}
	if len(fc.calls) != 1 {
		t.Fatalf("GetMetadata made %d requests, want exactly 1: %+v", len(fc.calls), fc.calls)
	}
	c := fc.calls[0]
	if c.method != http.MethodGet {
		t.Fatalf("method: got %s want GET", c.method)
	}
	if c.path != "/api/v1/namespaces/apps/secrets/app-db" {
		t.Fatalf("path: got %q", c.path)
	}
	if c.accept != "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1" {
		t.Fatalf("Accept: got %q, want the metadata-only media type character for character", c.accept)
	}
	if strings.Contains(c.accept, ", ") {
		t.Fatalf("Accept carries a fallback media type (%q): a server that cannot serve "+
			"PartialObjectMetadata would then return the whole Secret instead of 406", c.accept)
	}

	if got.Version.ID != "84219" {
		t.Fatalf("Version.ID: got %q want the resourceVersion 84219", got.Version.ID)
	}
	if !got.Version.CreatedAt.IsZero() {
		t.Fatalf("Version.CreatedAt must stay zero: a resourceVersion carries no timestamp, got %v", got.Version.CreatedAt)
	}
	if got.Labels["app"] != "db" || got.Labels["env"] != "uat" || len(got.Labels) != 2 {
		t.Fatalf("Labels: got %v, want metadata.labels verbatim", got.Labels)
	}
	wantCreated := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	if !got.CreatedAt.Equal(wantCreated) {
		t.Fatalf("CreatedAt: got %v want %v", got.CreatedAt, wantCreated)
	}
	wantUpdated := time.Date(2026, 4, 2, 9, 30, 0, 0, time.UTC)
	if !got.UpdatedAt.Equal(wantUpdated) {
		t.Fatalf("UpdatedAt: got %v want the newest managedFields time %v", got.UpdatedAt, wantUpdated)
	}
	if got.Checksum != "" {
		t.Fatal("Checksum must stay empty: a metadata-only read exposes no content hash " +
			"and the agent fills this after GetValue")
	}
}

func TestAcceptHeadersCarryNoFallback(t *testing.T) {
	cases := map[string]string{
		acceptPartialObjectMetadata:     "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1",
		acceptPartialObjectMetadataList: "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1",
	}
	for got, want := range cases {
		if got != want {
			t.Fatalf("Accept constant: got %q want %q", got, want)
		}
		if strings.Contains(got, ",") {
			t.Fatalf("Accept constant %q lists more than one media type; the bare "+
				"application/json fallback is what makes a non-conforming server return the value", got)
		}
	}
}

func TestGetMetadata_AnnotationsNeverReachLabels(t *testing.T) {
	const body = `{
      "kind": "PartialObjectMetadata",
      "metadata": {
        "name": "app-db",
        "resourceVersion": "7",
        "labels": {"app": "db"},
        "annotations": {
          "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"PASSWORD\":\"czNjcjN0\"}}",
          "owner": "platform"
        }
      }
    }`

	t.Run("default promotes nothing", func(t *testing.T) {
		p := newTestProvider(&fakeAPI{respond: replies(body)})
		got, err := p.GetMetadata(t.Context(), ref("app-db"))
		if err != nil {
			t.Fatalf("GetMetadata: %v", err)
		}
		if len(got.Labels) != 1 || got.Labels["app"] != "db" {
			t.Fatalf("Labels: got %v, want only metadata.labels", got.Labels)
		}
	})

	t.Run("allowlist opts a key in but never last-applied-configuration", func(t *testing.T) {
		p := newTestProvider(&fakeAPI{respond: replies(body)})
		p.annotationAllowlist = map[string]struct{}{
			"owner":                     {},
			lastAppliedConfigAnnotation: {},
		}
		got, err := p.GetMetadata(t.Context(), ref("app-db"))
		if err != nil {
			t.Fatalf("GetMetadata: %v", err)
		}
		if got.Labels["owner"] != "platform" {
			t.Fatalf("an allowlisted annotation should be promoted: %v", got.Labels)
		}
		if _, ok := got.Labels[lastAppliedConfigAnnotation]; ok {
			t.Fatal("kubectl.kubernetes.io/last-applied-configuration reached Labels: it holds the " +
				"object configuration kubectl apply sent, data included, and must be denied even when allowlisted")
		}
		for k, v := range got.Labels {
			if strings.Contains(v, "czNjcjN0") {
				t.Fatalf("label %q carries the secret body from an annotation", k)
			}
		}
	})
}

func TestGetMetadata_NotFound(t *testing.T) {
	fc := &fakeAPI{respond: fails(status(http.StatusNotFound, "NotFound"))}
	p := newTestProvider(fc)

	_, err := p.GetMetadata(t.Context(), ref("missing"))
	if !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("GetMetadata: expected ErrNotFound, got %v", err)
	}
}

func TestGetMetadata_NotAcceptableIsFatal(t *testing.T) {
	fc := &fakeAPI{respond: fails(status(http.StatusNotAcceptable, "NotAcceptable"))}
	p := newTestProvider(fc)

	md, err := p.GetMetadata(t.Context(), ref("app-db"))
	if !errors.Is(err, ErrMetadataUnsupported) {
		t.Fatalf("a 406 must surface as ErrMetadataUnsupported, not a value-bearing retry: %v", err)
	}
	if errors.Is(err, providers.ErrNotFound) {
		t.Fatal("a 406 must not be reported as not-found")
	}
	if len(fc.calls) != 1 {
		t.Fatalf("a 406 must not be retried with another media type, got %d calls", len(fc.calls))
	}
	if md.Version.ID != "" || md.Labels != nil {
		t.Fatalf("no metadata may be returned alongside a 406: %+v", md)
	}
}

func TestGetMetadata_FullSecretResponseRefused(t *testing.T) {
	// A server that ignored the media type answers with a whole Secret.
	// The connector models no data field, so the value is dropped at
	// decode time, and the kind check turns the downgrade into an error.
	const fullSecret = `{
      "kind": "Secret",
      "apiVersion": "v1",
      "metadata": {"name": "app-db", "resourceVersion": "9"},
      "type": "Opaque",
      "data": {"PASSWORD": "czNjcjN0LW1hcmtlci12YWx1ZQ=="}
    }`
	fc := &fakeAPI{respond: replies(fullSecret)}
	p := newTestProvider(fc)

	md, err := p.GetMetadata(t.Context(), ref("app-db"))
	if !errors.Is(err, ErrMetadataUnsupported) {
		t.Fatalf("a response that is not PartialObjectMetadata must be refused: %v", err)
	}
	if md.Version.ID != "" {
		t.Fatalf("no metadata may be salvaged from a full-Secret response: %+v", md)
	}
	if s := err.Error(); strings.Contains(s, "czNjcjN0") || strings.Contains(s, "PASSWORD") {
		t.Fatalf("the error echoes the response body: %q", s)
	}
}

func TestGetMetadata_VersionRefused(t *testing.T) {
	fc := &fakeAPI{respond: replies(metaBody)}
	p := newTestProvider(fc)
	r := ref("app-db")
	r.Version = "84219"

	_, err := p.GetMetadata(t.Context(), r)
	if !errors.Is(err, ErrVersionUnsupported) {
		t.Fatalf("a pinned version must be refused, not silently answered with current: %v", err)
	}
	if len(fc.calls) != 0 {
		t.Fatalf("a pinned version must be refused before any request, got %d calls", len(fc.calls))
	}
}

func TestGetMetadata_ForbiddenIsNotNotFound(t *testing.T) {
	fc := &fakeAPI{respond: fails(status(http.StatusForbidden, "Forbidden"))}
	p := newTestProvider(fc)

	_, err := p.GetMetadata(t.Context(), ref("app-db"))
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	if errors.Is(err, providers.ErrNotFound) {
		t.Fatal("a 403 must never be smeared into not-found: the Role is wrong, the secret may well exist")
	}
}

// --- ListMetadata -------------------------------------------------------

func TestListMetadata_PaginatesAndPushesSelectorDown(t *testing.T) {
	page1 := `{
      "kind": "PartialObjectMetadataList",
      "metadata": {"continue": "c-token-1", "resourceVersion": "1"},
      "items": [
        {"kind":"PartialObjectMetadata","metadata":{"name":"a","namespace":"apps","resourceVersion":"11","labels":{"env":"uat"}}},
        {"kind":"PartialObjectMetadata","metadata":{"name":"b","namespace":"apps","resourceVersion":"12","labels":{"env":"uat"}}}
      ]
    }`
	page2 := `{
      "kind": "PartialObjectMetadataList",
      "metadata": {"continue": ""},
      "items": [
        {"kind":"PartialObjectMetadata","metadata":{"name":"c","namespace":"apps","resourceVersion":"13","labels":{"env":"uat"}}}
      ]
    }`
	fc := &fakeAPI{respond: replies(page1, page2)}
	p := newTestProvider(fc)

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{
		Provider:      Kind,
		Scope:         "apps",
		LabelSelector: map[string]string{"env": "uat"},
	})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d entries over 2 pages, want 3: %+v", len(got), got)
	}
	if got[0].Ref.Name != "a" || got[2].Ref.Name != "c" {
		t.Fatalf("pages were not concatenated in order: %v %v", got[0].Ref, got[2].Ref)
	}
	if got[0].Ref.Scope != "apps" || got[0].Ref.Provider != Kind {
		t.Fatalf("Ref: got %+v", got[0].Ref)
	}
	if len(fc.calls) != 2 {
		t.Fatalf("want 2 requests, got %d", len(fc.calls))
	}
	first, second := fc.calls[0], fc.calls[1]
	if first.path != "/api/v1/namespaces/apps/secrets" {
		t.Fatalf("path: got %q", first.path)
	}
	if first.accept != "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1" {
		t.Fatalf("Accept: got %q", first.accept)
	}
	if first.query.Get("limit") != "500" {
		t.Fatalf("limit: got %q", first.query.Get("limit"))
	}
	if first.query.Get("labelSelector") != "env=uat" {
		t.Fatalf("labelSelector must be pushed down to the API server, got %q", first.query.Get("labelSelector"))
	}
	if first.query.Get("continue") != "" {
		t.Fatalf("the first page must not carry a continue token, got %q", first.query.Get("continue"))
	}
	if second.query.Get("continue") != "c-token-1" {
		t.Fatalf("the second page must carry metadata.continue, got %q", second.query.Get("continue"))
	}
	if second.query.Get("labelSelector") != "env=uat" {
		t.Fatalf("the selector must stay on every page, got %q", second.query.Get("labelSelector"))
	}
}

func TestListMetadata_SelectorReappliedLocally(t *testing.T) {
	// A server that ignores labelSelector must not be able to widen the
	// listing past what the caller asked for.
	const page = `{
      "kind": "PartialObjectMetadataList",
      "metadata": {},
      "items": [
        {"kind":"PartialObjectMetadata","metadata":{"name":"wanted","labels":{"env":"uat"}}},
        {"kind":"PartialObjectMetadata","metadata":{"name":"other","labels":{"env":"prod"}}},
        {"kind":"PartialObjectMetadata","metadata":{"name":"unlabelled"}}
      ]
    }`
	p := newTestProvider(&fakeAPI{respond: replies(page)})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Scope: "apps", LabelSelector: map[string]string{"env": "uat"}})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 1 || got[0].Ref.Name != "wanted" {
		t.Fatalf("got %+v, want only the matching entry", got)
	}
}

func TestListMetadata_ExpiredContinueRestartsTheWalk(t *testing.T) {
	page1 := `{"kind":"PartialObjectMetadataList","metadata":{"continue":"c1"},"items":[
        {"kind":"PartialObjectMetadata","metadata":{"name":"a","resourceVersion":"1"}}]}`
	final := `{"kind":"PartialObjectMetadataList","metadata":{},"items":[
        {"kind":"PartialObjectMetadata","metadata":{"name":"a","resourceVersion":"1"}},
        {"kind":"PartialObjectMetadata","metadata":{"name":"b","resourceVersion":"2"}}]}`
	fc := &fakeAPI{respond: func(c apiCall, n int) (json.RawMessage, error) {
		switch n {
		case 1:
			return json.RawMessage(page1), nil
		case 2:
			// The continue token aged out (default 5 minutes).
			return nil, status(http.StatusGone, "Expired")
		default:
			if c.query.Get("continue") != "" {
				return nil, fmt.Errorf("restart must begin without a continue token, got %q", c.query.Get("continue"))
			}
			return json.RawMessage(final), nil
		}
	}}
	p := newTestProvider(fc)

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Scope: "apps"})
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("after a restart the walk must return the full listing once, got %+v", got)
	}
	if len(fc.calls) != 3 {
		t.Fatalf("want 3 requests (page, 410, restart), got %d", len(fc.calls))
	}
}

func TestListMetadata_ExpiredContinueGivesUpEventually(t *testing.T) {
	fc := &fakeAPI{respond: fails(status(http.StatusGone, "Expired"))}
	p := newTestProvider(fc)

	_, err := p.ListMetadata(t.Context(), providers.ProviderScope{Scope: "apps"})
	if err == nil {
		t.Fatal("expected an error when every attempt expires")
	}
	if len(fc.calls) != maxListRestarts+1 {
		t.Fatalf("want %d attempts, got %d", maxListRestarts+1, len(fc.calls))
	}
}

func TestListMetadata_WrongKindRefused(t *testing.T) {
	const secretList = `{"kind":"SecretList","metadata":{},"items":[
        {"kind":"Secret","metadata":{"name":"a"},"data":{"PASSWORD":"czNjcjN0"}}]}`
	p := newTestProvider(&fakeAPI{respond: replies(secretList)})

	got, err := p.ListMetadata(t.Context(), providers.ProviderScope{Scope: "apps"})
	if !errors.Is(err, ErrMetadataUnsupported) {
		t.Fatalf("a SecretList answer to a metadata-only list must be refused: %v", err)
	}
	if got != nil {
		t.Fatalf("no entries may be returned from a value-bearing list: %+v", got)
	}
}

func TestNamespaceIsRequiredAndAllowlisted(t *testing.T) {
	t.Run("no namespace anywhere", func(t *testing.T) {
		fc := &fakeAPI{}
		p := newTestProvider(fc)
		p.namespace = ""
		if _, err := p.ListMetadata(t.Context(), providers.ProviderScope{}); !errors.Is(err, ErrNamespaceRequired) {
			t.Fatalf("an empty namespace must be refused rather than listing the cluster: %v", err)
		}
		if _, err := p.GetMetadata(t.Context(), providers.SecretRef{Name: "app-db"}); !errors.Is(err, ErrNamespaceRequired) {
			t.Fatalf("GetMetadata: %v", err)
		}
		if len(fc.calls) != 0 {
			t.Fatalf("no request may be made without a namespace, got %d", len(fc.calls))
		}
	})

	t.Run("outside the allowlist", func(t *testing.T) {
		fc := &fakeAPI{}
		p := newTestProvider(fc)
		p.namespaceAllowlist = map[string]struct{}{"apps": {}}
		if _, err := p.ListMetadata(t.Context(), providers.ProviderScope{Scope: "kube-system"}); !errors.Is(err, ErrNamespaceNotAllowed) {
			t.Fatalf("expected ErrNamespaceNotAllowed, got %v", err)
		}
		if len(fc.calls) != 0 {
			t.Fatalf("no request may be made for a denied namespace, got %d", len(fc.calls))
		}
	})

	t.Run("invalid namespace", func(t *testing.T) {
		p := newTestProvider(&fakeAPI{})
		_, err := p.GetMetadata(t.Context(), providers.SecretRef{Scope: "Apps/../kube-system", Name: "x"})
		if !errors.Is(err, ErrInvalidName) {
			t.Fatalf("expected ErrInvalidName, got %v", err)
		}
	})
}

// --- GetValue -----------------------------------------------------------

func TestGetValue_DecodesDataIntoOneJSONBundle(t *testing.T) {
	// encoding/json base64-decodes a []byte field, so the connector does
	// no decoding of its own.
	const secret = `{
      "kind": "Secret",
      "metadata": {"name": "app-db", "resourceVersion": "84219"},
      "type": "Opaque",
      "data": {"PASSWORD": "czNjcjN0", "USERNAME": "YXBw"}
    }`
	fc := &fakeAPI{respond: replies(secret)}
	p := newTestProvider(fc)

	got, err := p.GetValue(t.Context(), ref("app-db"))
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if string(got.Bytes) != `{"PASSWORD":"s3cr3t","USERNAME":"app"}` {
		t.Fatalf("bundle: got %s", got.Bytes)
	}
	if got.ContentType != "application/json" {
		t.Fatalf("ContentType: got %q", got.ContentType)
	}
	if len(fc.calls) != 1 || fc.calls[0].accept != acceptJSON {
		t.Fatalf("GetValue must read the Secret with a plain Accept, got %+v", fc.calls)
	}
	if fc.calls[0].path != "/api/v1/namespaces/apps/secrets/app-db" {
		t.Fatalf("path: got %q", fc.calls[0].path)
	}
}

func TestGetValue_BinaryEntryRefused(t *testing.T) {
	// "//4A" decodes to 0xff 0xfe 0x00, which is not valid UTF-8 and
	// cannot be carried in a JSON string without substitution.
	const secret = `{"kind":"Secret","metadata":{"name":"app-db"},"data":{"keystore":"//4A"}}`
	p := newTestProvider(&fakeAPI{respond: replies(secret)})

	got, err := p.GetValue(t.Context(), ref("app-db"))
	if !errors.Is(err, ErrBinaryValue) {
		t.Fatalf("expected ErrBinaryValue, got %v", err)
	}
	if got.Bytes != nil {
		t.Fatalf("no bytes may be returned alongside the refusal: %q", got.Bytes)
	}
	if strings.Contains(err.Error(), "keystore") {
		t.Fatalf("the error names the entry: %q", err.Error())
	}
}

func TestGetValue_NotFoundAndVersion(t *testing.T) {
	t.Run("not found", func(t *testing.T) {
		p := newTestProvider(&fakeAPI{respond: fails(status(http.StatusNotFound, "NotFound"))})
		if _, err := p.GetValue(t.Context(), ref("missing")); !errors.Is(err, providers.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
	})
	t.Run("pinned version", func(t *testing.T) {
		fc := &fakeAPI{}
		p := newTestProvider(fc)
		r := ref("app-db")
		r.Version = "84219"
		if _, err := p.GetValue(t.Context(), r); !errors.Is(err, ErrVersionUnsupported) {
			t.Fatalf("a pinned read must be refused, not served the current value: %v", err)
		}
		if len(fc.calls) != 0 {
			t.Fatalf("no request may be made for a pinned version, got %d", len(fc.calls))
		}
	})
}

// --- PutValue -----------------------------------------------------------

const patchOK = `{"kind":"Secret","metadata":{"name":"app-db","namespace":"apps","resourceVersion":"84220"}}`

func TestPutValue_BundleExplodedIntoStringData(t *testing.T) {
	fc := &fakeAPI{respond: replies(patchOK)}
	p := newTestProvider(fc)

	ver, err := p.PutValue(t.Context(), ref("app-db"),
		providers.SecretValue{Bytes: []byte(`{"PASSWORD":"s3cr3t","USERNAME":"app"}`), ContentType: "application/json"},
		providers.PutOptions{IfMatch: "84219"})
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if ver.ID != "84220" {
		t.Fatalf("version: got %q want the new resourceVersion", ver.ID)
	}
	if len(fc.calls) != 1 {
		t.Fatalf("a strategic merge patch needs no read first, got %d calls", len(fc.calls))
	}
	c := fc.calls[0]
	if c.method != http.MethodPatch || c.path != "/api/v1/namespaces/apps/secrets/app-db" {
		t.Fatalf("request: got %s %s", c.method, c.path)
	}
	if c.contentType != "application/strategic-merge-patch+json" {
		t.Fatalf("Content-Type: got %q; maps merge per key only for a strategic merge patch", c.contentType)
	}
	if c.query.Get("fieldManager") != defaultFieldManager {
		t.Fatalf("fieldManager: got %q", c.query.Get("fieldManager"))
	}
	want := `{"metadata":{"resourceVersion":"84219"},"stringData":{"PASSWORD":"s3cr3t","USERNAME":"app"}}`
	if string(c.body) != want {
		t.Fatalf("patch body:\n got %s\nwant %s", c.body, want)
	}
	if strings.Contains(string(c.body), "czNjcjN0") {
		t.Fatal("the value is base64-encoded in the body: encoding/json already encodes a data entry, " +
			"so encoding it here makes every consumer decode the value into base64 text")
	}
}

func TestPutValue_BundleScalarsAndInvalidKeys(t *testing.T) {
	t.Run("numbers and booleans keep their JSON spelling", func(t *testing.T) {
		fc := &fakeAPI{respond: replies(patchOK)}
		p := newTestProvider(fc)
		_, err := p.PutValue(t.Context(), ref("app-db"),
			providers.SecretValue{Bytes: []byte(`{"DEBUG":true,"PORT":5432}`)}, providers.PutOptions{})
		if err != nil {
			t.Fatalf("PutValue: %v", err)
		}
		want := `{"stringData":{"DEBUG":"true","PORT":"5432"}}`
		if string(fc.calls[0].body) != want {
			t.Fatalf("patch body:\n got %s\nwant %s", fc.calls[0].body, want)
		}
	})

	t.Run("a key Kubernetes would reject is refused, not renamed", func(t *testing.T) {
		fc := &fakeAPI{respond: replies(patchOK)}
		p := newTestProvider(fc)
		_, err := p.PutValue(t.Context(), ref("app-db"),
			providers.SecretValue{Bytes: []byte(`{"bad/key":"x"}`)}, providers.PutOptions{})
		if !errors.Is(err, ErrInvalidName) {
			t.Fatalf("expected ErrInvalidName, got %v", err)
		}
		if len(fc.calls) != 0 {
			t.Fatalf("the key must be refused before the request, got %d calls", len(fc.calls))
		}
	})
}

func TestPutValue_NonBundleValues(t *testing.T) {
	t.Run("binary goes to data, base64-encoded exactly once", func(t *testing.T) {
		raw := []byte{0x00, 0x01, 0xff, 0xfe}
		fc := &fakeAPI{respond: replies(patchOK)}
		p := newTestProvider(fc)
		if _, err := p.PutValue(t.Context(), ref("app-db"),
			providers.SecretValue{Bytes: raw, ContentType: "application/octet-stream"},
			providers.PutOptions{}); err != nil {
			t.Fatalf("PutValue: %v", err)
		}
		var body struct {
			Data map[string]string `json:"data"`
		}
		if err := json.Unmarshal(fc.calls[0].body, &body); err != nil {
			t.Fatalf("patch body is not JSON: %v", err)
		}
		encoded, ok := body.Data[defaultValueKey]
		if !ok {
			t.Fatalf("no data entry in %s", fc.calls[0].body)
		}
		// Exactly one decode must yield the original bytes. A second
		// layer of base64 is the quiet bug this guards.
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("data entry is not base64: %v", err)
		}
		if string(decoded) != string(raw) {
			t.Fatalf("one base64 decode gave %q, want the original bytes %q", decoded, raw)
		}
		if strings.Contains(string(fc.calls[0].body), "stringData") {
			t.Fatal("bytes that are not valid UTF-8 must not go through stringData")
		}
	})

	t.Run("text goes to stringData under one key", func(t *testing.T) {
		fc := &fakeAPI{respond: replies(patchOK)}
		p := newTestProvider(fc)
		if _, err := p.PutValue(t.Context(), ref("app-db"),
			providers.SecretValue{Bytes: []byte("plain-text-token"), ContentType: "text/plain"},
			providers.PutOptions{}); err != nil {
			t.Fatalf("PutValue: %v", err)
		}
		want := `{"stringData":{"value":"plain-text-token"}}`
		if string(fc.calls[0].body) != want {
			t.Fatalf("patch body:\n got %s\nwant %s", fc.calls[0].body, want)
		}
	})

	t.Run("a nested JSON document is not a bundle", func(t *testing.T) {
		doc := `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`
		fc := &fakeAPI{respond: replies(patchOK)}
		p := newTestProvider(fc)
		if _, err := p.PutValue(t.Context(), ref("app-db"),
			providers.SecretValue{Bytes: []byte(doc), ContentType: "application/json"},
			providers.PutOptions{}); err != nil {
			t.Fatalf("PutValue: %v", err)
		}
		var body struct {
			StringData map[string]string `json:"stringData"`
		}
		if err := json.Unmarshal(fc.calls[0].body, &body); err != nil {
			t.Fatalf("patch body is not JSON: %v", err)
		}
		if len(body.StringData) != 1 || body.StringData[defaultValueKey] != doc {
			t.Fatalf("a document with a nested member must be stored whole under one key, got %v", body.StringData)
		}
	})
}

func TestPutValue_CreateFallbackOnNotFound(t *testing.T) {
	fc := &fakeAPI{respond: func(c apiCall, n int) (json.RawMessage, error) {
		if c.method == http.MethodPatch {
			return nil, status(http.StatusNotFound, "NotFound")
		}
		return json.RawMessage(`{"kind":"Secret","metadata":{"name":"app-db","resourceVersion":"1"}}`), nil
	}}
	p := newTestProvider(fc)

	ver, err := p.PutValue(t.Context(), ref("app-db"),
		providers.SecretValue{Bytes: []byte(`{"PASSWORD":"s3cr3t"}`)},
		providers.PutOptions{Labels: map[string]string{"app": "db"}})
	if err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if ver.ID != "1" {
		t.Fatalf("version: got %q", ver.ID)
	}
	if len(fc.calls) != 2 {
		t.Fatalf("want a patch then a create, got %d calls", len(fc.calls))
	}
	create := fc.calls[1]
	if create.method != http.MethodPost || create.path != "/api/v1/namespaces/apps/secrets" {
		t.Fatalf("create request: got %s %s", create.method, create.path)
	}
	want := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"app-db","namespace":"apps",` +
		`"labels":{"app":"db"}},"type":"Opaque","stringData":{"PASSWORD":"s3cr3t"}}`
	if string(create.body) != want {
		t.Fatalf("create body:\n got %s\nwant %s", create.body, want)
	}
}

func TestPutValue_IfMatchOnMissingSecretIsAConflict(t *testing.T) {
	fc := &fakeAPI{respond: fails(status(http.StatusNotFound, "NotFound"))}
	p := newTestProvider(fc)

	_, err := p.PutValue(t.Context(), ref("app-db"),
		providers.SecretValue{Bytes: []byte(`{"PASSWORD":"s3cr3t"}`)},
		providers.PutOptions{IfMatch: "84219"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a caller that required a current version must not get a fresh create: %v", err)
	}
	if len(fc.calls) != 1 {
		t.Fatalf("the create fallback must be skipped when IfMatch was set, got %d calls", len(fc.calls))
	}
}

func TestPutValue_StatusMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want error
		not  error
	}{
		{"conflict", status(http.StatusConflict, "Conflict"), ErrConflict, providers.ErrNotFound},
		{"forbidden", status(http.StatusForbidden, "Forbidden"), ErrForbidden, providers.ErrNotFound},
		{"too large", status(http.StatusRequestEntityTooLarge, "RequestEntityTooLarge"), ErrTooLarge, nil},
		{"invalid", status(http.StatusUnprocessableEntity, "Invalid"), ErrInvalid, ErrImmutable},
		{
			"immutable",
			status(http.StatusUnprocessableEntity, "Invalid", statusCause{Reason: "FieldValueForbidden", Field: "data"}),
			ErrImmutable,
			nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestProvider(&fakeAPI{respond: fails(tc.err)})
			_, err := p.PutValue(t.Context(), ref("app-db"),
				providers.SecretValue{Bytes: []byte(`{"PASSWORD":"s3cr3t"}`)}, providers.PutOptions{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.not != nil && errors.Is(err, tc.not) {
				t.Fatalf("got %v, which must not be %v", err, tc.not)
			}
		})
	}
}

func TestPutValue_RefusedBeforeAnyRequest(t *testing.T) {
	big := strings.Repeat("a", maxSecretSize+1)
	cases := []struct {
		name  string
		value providers.SecretValue
		opts  providers.PutOptions
		want  error
	}{
		{
			name:  "label value Kubernetes would reject",
			value: providers.SecretValue{Bytes: []byte(`{"PASSWORD":"s3cr3t"}`)},
			opts:  providers.PutOptions{Labels: map[string]string{"app": strings.Repeat("x", maxLabelValueLength+1)}},
			want:  ErrInvalidName,
		},
		{
			name:  "label key with a space",
			value: providers.SecretValue{Bytes: []byte(`{"PASSWORD":"s3cr3t"}`)},
			opts:  providers.PutOptions{Labels: map[string]string{"owning team": "platform"}},
			want:  ErrInvalidName,
		},
		{
			name:  "value over the 1 MiB cap",
			value: providers.SecretValue{Bytes: []byte(big)},
			want:  ErrTooLarge,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeAPI{respond: replies(patchOK)}
			p := newTestProvider(fc)
			if _, err := p.PutValue(t.Context(), ref("app-db"), tc.value, tc.opts); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(fc.calls) != 0 {
				t.Fatalf("the write must be refused before the request, got %d calls", len(fc.calls))
			}
		})
	}
}

// --- no value in an error ------------------------------------------------

// TestErrorsNeverCarryTheValue fails if a secret value can reach an error
// message. Every case feeds the marker through a different failure path.
func TestErrorsNeverCarryTheValue(t *testing.T) {
	const marker = "s3cr3t-marker-value"
	markerB64 := base64.StdEncoding.EncodeToString([]byte(marker))

	cases := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{
			name: "GetValue on a binary entry",
			run: func(t *testing.T) error {
				// The marker plus a byte that is not valid UTF-8.
				enc := base64.StdEncoding.EncodeToString(append([]byte(marker), 0xff))
				body := fmt.Sprintf(`{"kind":"Secret","metadata":{"name":"app-db"},"data":{"PASSWORD":%q}}`, enc)
				p := newTestProvider(&fakeAPI{respond: replies(body)})
				_, err := p.GetValue(t.Context(), ref("app-db"))
				return err
			},
		},
		{
			name: "GetMetadata answered with a whole Secret",
			run: func(t *testing.T) error {
				body := fmt.Sprintf(`{"kind":"Secret","metadata":{"name":"app-db"},"data":{"PASSWORD":%q}}`, markerB64)
				p := newTestProvider(&fakeAPI{respond: replies(body)})
				_, err := p.GetMetadata(t.Context(), ref("app-db"))
				return err
			},
		},
		{
			name: "PutValue refused for a bad key",
			run: func(t *testing.T) error {
				p := newTestProvider(&fakeAPI{})
				_, err := p.PutValue(t.Context(), ref("app-db"),
					providers.SecretValue{Bytes: []byte(fmt.Sprintf(`{"bad key":%q}`, marker))}, providers.PutOptions{})
				return err
			},
		},
		{
			name: "PutValue over the size cap",
			run: func(t *testing.T) error {
				p := newTestProvider(&fakeAPI{})
				big := marker + strings.Repeat("a", maxSecretSize)
				_, err := p.PutValue(t.Context(), ref("app-db"), providers.SecretValue{Bytes: []byte(big)}, providers.PutOptions{})
				return err
			},
		},
		{
			name: "PutValue rejected by the API server",
			run: func(t *testing.T) error {
				p := newTestProvider(&fakeAPI{respond: fails(status(http.StatusUnprocessableEntity, "Invalid"))})
				_, err := p.PutValue(t.Context(), ref("app-db"),
					providers.SecretValue{Bytes: []byte(fmt.Sprintf(`{"PASSWORD":%q}`, marker))}, providers.PutOptions{})
				return err
			},
		},
		{
			name: "a Status body that quotes the value",
			run: func(t *testing.T) error {
				body := fmt.Sprintf(`{"kind":"Status","status":"Failure","reason":"Invalid",
                  "message":"Secret \"app-db\" is invalid: data[PASSWORD]: Invalid value: %q",
                  "details":{"causes":[{"reason":"FieldValueInvalid","field":"data[PASSWORD]",
                  "message":"Invalid value: %q"}]},"code":422}`, marker, marker)
				se := newStatusError(http.StatusUnprocessableEntity, []byte(body))
				return apiError("put", ref("app-db"), se)
			},
		},
		{
			name: "a transport failure",
			run: func(t *testing.T) error {
				p := newTestProvider(&fakeAPI{respond: fails(ErrUnreachable)})
				_, err := p.PutValue(t.Context(), ref("app-db"),
					providers.SecretValue{Bytes: []byte(fmt.Sprintf(`{"PASSWORD":%q}`, marker))}, providers.PutOptions{})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(t)
			if err == nil {
				t.Fatal("expected an error")
			}
			msg := err.Error()
			for _, bad := range []string{marker, markerB64, base64.StdEncoding.EncodeToString(append([]byte(marker), 0xff))} {
				if strings.Contains(msg, bad) {
					t.Fatalf("the error carries the secret value: %q", msg)
				}
			}
			if !strings.Contains(msg, "app-db") {
				t.Fatalf("the error should still name the ref and the operation: %q", msg)
			}
		})
	}
}

// TestMetadataPathCannotReachAValue reads this package's own source and
// fails if a metadata-plane function can reach a value: a plain
// application/json GET, or the value-bearing response type. It is the
// archguard analogue for this connector.
func TestMetadataPathCannotReachAValue(t *testing.T) {
	bodies := funcBodies(t, "kubernetessecret.go")

	for _, name := range []string{"GetMetadata", "ListMetadata", "listOnce", "metadataFrom", "labelsFrom"} {
		body, ok := bodies[name]
		if !ok {
			t.Fatalf("%s is gone from kubernetessecret.go; this guard needs updating", name)
		}
		if strings.Contains(body, "acceptJSON") {
			t.Fatalf("%s issues a request with the plain JSON Accept header: a metadata read "+
				"must never be able to return the value", name)
		}
		if strings.Contains(body, "secretObject") {
			t.Fatalf("%s decodes the value-bearing Secret type", name)
		}
	}
	if !strings.Contains(bodies["GetMetadata"], "acceptPartialObjectMetadata") {
		t.Fatal("GetMetadata no longer asks for PartialObjectMetadata")
	}
	if !strings.Contains(bodies["listOnce"], "acceptPartialObjectMetadataList") {
		t.Fatal("the metadata walk no longer asks for PartialObjectMetadataList")
	}

	var decoders []string
	for name, body := range bodies {
		if strings.Contains(body, "secretObject") {
			decoders = append(decoders, name)
		}
	}
	if len(decoders) != 1 || decoders[0] != "GetValue" {
		t.Fatalf("only GetValue may decode a Secret with its data map, got %v", decoders)
	}
}

// funcBodies returns the source of every function in path, keyed by
// name. The doc comment is excluded, so a comment that mentions a header
// cannot satisfy or trip a guard.
func funcBodies(t *testing.T, path string) map[string]string {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := make(map[string]string, len(file.Decls))
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		start := fset.Position(fd.Pos()).Offset
		end := fset.Position(fd.End()).Offset
		out[fd.Name.Name] = string(src[start:end])
	}
	return out
}

// --- configuration --------------------------------------------------------

func TestInClusterConfig(t *testing.T) {
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	t.Run("builds the origin, CA and token paths", func(t *testing.T) {
		got, err := inClusterConfig(env(map[string]string{
			"KUBERNETES_SERVICE_HOST": "10.96.0.1",
			"KUBERNETES_SERVICE_PORT": "443",
		}), "/sa")
		if err != nil {
			t.Fatalf("inClusterConfig: %v", err)
		}
		if got.Server != "https://10.96.0.1:443" {
			t.Fatalf("Server: got %q", got.Server)
		}
		if got.CAFile != filepath.Join("/sa", "ca.crt") || got.TokenFile != filepath.Join("/sa", "token") {
			t.Fatalf("mount paths: got %+v", got)
		}
	})

	t.Run("outside a pod", func(t *testing.T) {
		if _, err := inClusterConfig(env(nil), "/sa"); !errors.Is(err, ErrNotInCluster) {
			t.Fatalf("expected ErrNotInCluster, got %v", err)
		}
	})

	t.Run("a host or port that is not one", func(t *testing.T) {
		_, err := inClusterConfig(env(map[string]string{
			"KUBERNETES_SERVICE_HOST": "10.96.0.1",
			"KUBERNETES_SERVICE_PORT": "not-a-port",
		}), "/sa")
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
		_, err = inClusterConfig(env(map[string]string{
			"KUBERNETES_SERVICE_HOST": "api server/../etc",
			"KUBERNETES_SERVICE_PORT": "443",
		}), "/sa")
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
	})
}

func TestNew(t *testing.T) {
	// in-cluster is the only auth method, so a valid config names a
	// namespace and the environment supplies the rest.
	inCluster := func(mutate func(providers.Config)) providers.Config {
		cfg := providers.Config{ConfigNamespace: "apps"}
		if mutate != nil {
			mutate(cfg)
		}
		return cfg
	}
	podEnv := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte("projected-token"), 0o600); err != nil {
			t.Fatal(err)
		}
		// The in-cluster path loads saDir/ca.crt as its only trust
		// anchor, so the fake pod needs a parsable certificate.
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader,
			&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, IsCA: true, BasicConstraintsValid: true},
			&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, IsCA: true, BasicConstraintsValid: true},
			&key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
		t.Setenv("KUBERNETES_SERVICE_PORT", "443")
		return dir
	}

	t.Run("in-cluster defaults", func(t *testing.T) {
		dir := podEnv(t)
		got, err := New(t.Context(), inCluster(func(c providers.Config) { c[ConfigServiceAccountDir] = dir }))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		p, ok := got.(*Provider)
		if !ok {
			t.Fatalf("New returned %T", got)
		}
		if p.namespace != "apps" || p.valueKey != defaultValueKey || p.fieldManager != defaultFieldManager {
			t.Fatalf("defaults: got %+v", p)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  providers.Config
			want error
		}{
			{"unsupported auth method", inCluster(func(c providers.Config) { c[ConfigAuthMethod] = "exec" }), ErrInvalidConfig},
			{"no namespace and no allowlist", inCluster(func(c providers.Config) { delete(c, ConfigNamespace) }), ErrNamespaceRequired},
			{"an invalid namespace", inCluster(func(c providers.Config) { c[ConfigNamespace] = "Apps" }), ErrInvalidConfig},
			{"an allowlist that is not a list", inCluster(func(c providers.Config) { c[ConfigNamespaceAllowlist] = "apps" }), ErrInvalidConfig},
			{"an allowlist of non-strings", inCluster(func(c providers.Config) { c[ConfigNamespaceAllowlist] = []any{1} }), ErrInvalidConfig},
			{"an invalid value key", inCluster(func(c providers.Config) { c[ConfigValueKey] = "bad/key" }), ErrInvalidConfig},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := podEnv(t)
				tc.cfg[ConfigServiceAccountDir] = dir
				if _, err := New(t.Context(), tc.cfg); !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
			})
		}
	})

	t.Run("an allowlist alone is enough", func(t *testing.T) {
		dir := podEnv(t)
		cfg := inCluster(func(c providers.Config) {
			delete(c, ConfigNamespace)
			c[ConfigServiceAccountDir] = dir
			c[ConfigNamespaceAllowlist] = []any{"apps", "apps-uat"}
		})
		got, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		p := got.(*Provider)
		if len(p.namespaceAllowlist) != 2 {
			t.Fatalf("allowlist: got %v", p.namespaceAllowlist)
		}
		// With no default namespace every call must name one.
		if _, err := p.ListMetadata(t.Context(), providers.ProviderScope{}); !errors.Is(err, ErrNamespaceRequired) {
			t.Fatalf("expected ErrNamespaceRequired, got %v", err)
		}
	})

	t.Run("in-cluster outside a pod", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		t.Setenv("KUBERNETES_SERVICE_PORT", "")
		if _, err := New(t.Context(), providers.Config{ConfigNamespace: "apps"}); !errors.Is(err, ErrNotInCluster) {
			t.Fatalf("expected ErrNotInCluster, got %v", err)
		}
	})
}

func TestNew_RefusesCredentialAndDestinationInConfig(t *testing.T) {
	// A job payload reaches this connector as target_provider_config, so
	// a config that named the destination and carried the credential
	// would let a payload point this pod's own service account token at
	// a host of the caller's choosing.
	for _, k := range []string{"server", "token", "tokenFile", "caFile", "kubeconfig", "insecureHTTP"} {
		if _, err := New(t.Context(), providers.Config{
			ConfigNamespace: "tenant-a-uat",
			k:               "anything",
		}); !errors.Is(err, ErrCredentialInConfig) {
			t.Errorf("config key %q: err = %v, want ErrCredentialInConfig", k, err)
		}
	}
}

func TestLabelSelectorQuery(t *testing.T) {
	got, err := labelSelectorQuery(map[string]string{"env": "uat", "app.kubernetes.io/name": "db"})
	if err != nil {
		t.Fatalf("labelSelectorQuery: %v", err)
	}
	if got != "app.kubernetes.io/name=db,env=uat" {
		t.Fatalf("selector: got %q, want the keys sorted", got)
	}
	if empty, err := labelSelectorQuery(nil); err != nil || empty != "" {
		t.Fatalf("an empty selector: got %q %v", empty, err)
	}
	for _, sel := range []map[string]string{
		{"env,injected=yes": "uat"},
		{"env": "uat,injected=yes"},
		{"": "uat"},
	} {
		if _, err := labelSelectorQuery(sel); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("selector %v must be refused rather than sent, got %v", sel, err)
		}
	}
}

func TestValidation(t *testing.T) {
	t.Run("secret keys", func(t *testing.T) {
		for _, ok := range []string{"PASSWORD", "tls.crt", "a_b-c.d", strings.Repeat("k", maxKeyLength)} {
			if err := validateSecretKey(ok); err != nil {
				t.Fatalf("%q should be a valid key: %v", ok, err)
			}
		}
		for _, bad := range []string{"", ".", "..", "a/b", "a b", "ünïcode", strings.Repeat("k", maxKeyLength+1)} {
			if err := validateSecretKey(bad); !errors.Is(err, ErrInvalidName) {
				t.Fatalf("%q should be refused, got %v", bad, err)
			}
		}
	})

	t.Run("secret names and namespaces", func(t *testing.T) {
		for _, ok := range []string{"app-db", "app.db.0"} {
			if err := validateSecretName(ok); err != nil {
				t.Fatalf("%q should be a valid name: %v", ok, err)
			}
		}
		for _, bad := range []string{"", "App-DB", "../etc", "a//b", "-db", strings.Repeat("n", 254)} {
			if err := validateSecretName(bad); !errors.Is(err, ErrInvalidName) {
				t.Fatalf("name %q should be refused, got %v", bad, err)
			}
		}
		for _, bad := range []string{"", "Apps", "apps.uat", strings.Repeat("n", 64)} {
			if err := validateNamespace(bad); !errors.Is(err, ErrInvalidName) {
				t.Fatalf("namespace %q should be refused, got %v", bad, err)
			}
		}
	})

	t.Run("an invalid name never echoes the input", func(t *testing.T) {
		// A caller can put a value where a name belongs; the refusal
		// must describe the rule, not repeat the input.
		for _, err := range []error{
			validateSecretKey("leaked value as a key"),
			validateSecretName("leaked value as a name"),
			validateNamespace("leaked value as a namespace"),
			validateLabelValue("leaked value as a label"),
		} {
			if err == nil {
				t.Fatal("expected the input to be refused")
			}
			if strings.Contains(err.Error(), "leaked value") {
				t.Fatalf("the error echoes its input: %q", err.Error())
			}
		}
	})
}

func TestSafeTokenDropsAnythingButAToken(t *testing.T) {
	for _, bad := range []string{
		`Invalid value: "s3cr3t"`,
		"FieldValueInvalid\nlevel=info msg=pwned",
		strings.Repeat("R", 65),
	} {
		if got := safeToken(bad, 64); got != "" {
			t.Fatalf("safeToken(%q) = %q, want it dropped whole: filtering characters out "+
				"would keep the rest of a crafted reason in the log line", bad, got)
		}
	}
	for _, ok := range []string{"NotFound", "FieldValueForbidden", "data[PASSWORD]", "metadata.name"} {
		if got := safeToken(ok, 64); got != ok {
			t.Fatalf("safeToken(%q) = %q, want it kept", ok, got)
		}
	}
}
