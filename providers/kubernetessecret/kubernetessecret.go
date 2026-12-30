// Package kubernetessecret implements providers.Provider against
// Kubernetes core/v1 Secrets.
//
// # Client
//
// This connector talks to the API server over net/http and imports no
// k8s.io module. That is a correctness decision before it is a weight
// one: GetMetadata is only allowed to issue a metadata-only GET with no
// media-type fallback, so that an API server which cannot serve
// PartialObjectMetadata answers 406 instead of shipping the value.
// client-go's metadata client hardcodes the opposite — its Accept header
// ends in a bare "application/json", and on that fallback it unmarshals a
// full Secret into a PartialObjectMetadata and returns it after a shape
// check. The Go caller sees clean metadata while the plaintext has
// already crossed the wire into the control plane. The Accept header is
// the whole point of this connector, so the connector owns the client.
//
// # Auth
//
//   - in-cluster (default): KUBERNETES_SERVICE_HOST/PORT plus the
//     kubelet-mounted token and ca.crt under ServiceAccountDir. The
//     projected token rotates in place, so it is re-read when the file
//     changes, with a one-minute backstop.
//   - token: an explicit server URL and a static bearer token or token
//     file, for out-of-cluster use and local dev. Discouraged in
//     production; prefer the projected token.
//
// Exec credential plugins (aws eks get-token, gke-gcloud-auth-plugin,
// kubelogin) and client certificates are not supported: they would put
// an external binary or a long-lived key in the agent image. Run the
// agent in the cluster it reads.
//
// # Metadata vs. value split
//
//   - GetMetadata issues exactly one request: GET of the Secret with
//     Accept: application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1
//     and no fallback media type. The response is a
//     metav1.PartialObjectMetadata — TypeMeta plus ObjectMeta, with no
//     field a Secret's data map could occupy. A server that will not
//     honour the media type answers 406, which this connector surfaces
//     as ErrMetadataUnsupported rather than downgrading to a value-bearing
//     read. A response whose kind is not PartialObjectMetadata is
//     refused the same way.
//   - ListMetadata pages through the namespace with
//     Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,
//     again with no fallback, following metadata.continue until it is
//     empty. An expired continue token (410 Gone) restarts the walk.
//   - GetValue reads the Secret with a plain Accept: application/json.
//     Agent only.
//   - PutValue patches the Secret. Strategic-merge maps merge per key,
//     so untouched keys survive and the write path never reads a value.
//
// RBAC note: metadata-only is a response-shape negotiation, not an
// authorization attribute. The get/list verb on secrets is the same
// either way, so a Role that lets a component call GetMetadata also lets
// it read values. The split is enforced by this code, not by the
// cluster. Agent Mode — where the control plane holds no kubeconfig at
// all — is the real control.
//
// # Labels and the annotation hazard
//
// metadata.labels is already map[string]string and is returned verbatim
// in a metadata-only response, so it maps straight onto
// SecretMetadata.Labels (see that field's doc comment in
// providers.SecretMetadata for the catalog trust boundary that applies
// to every connector). Uniquely among the connectors, filtering is
// server-side: ProviderScope.LabelSelector becomes a labelSelector query
// parameter instead of a post-filter. The result is filtered again
// locally, so a server that ignores the selector cannot widen a listing.
//
// metadata.annotations comes back in the same metadata-only response and
// can carry the entire Secret: kubectl apply writes the object
// configuration, data and all, into
// kubectl.kubernetes.io/last-applied-configuration. That has reached
// production repeatedly (CVE-2023-40029 and its follow-up in another
// project, and an OpenShift support-bundle leak). Annotations are
// therefore NOT promoted into Labels by default. A deployment may opt
// specific annotation keys in with ConfigAnnotationAllowlist;
// kubectl.kubernetes.io/last-applied-configuration is denied regardless
// of what the allowlist says.
//
// # Versioning
//
// A Secret has no version history and no version subresource: there is
// exactly one current data map, and a prior value is unrecoverable once
// overwritten.
//
//   - metadata.resourceVersion is NOT a value version. A get with a
//     resourceVersion means "not older than", never "that exact earlier
//     content". GetMetadata and GetValue therefore REFUSE a non-empty
//     SecretRef.Version with ErrVersionUnsupported instead of quietly
//     serving current, which is how a pinned read turns into an
//     unpinned one.
//   - SecretVersion.ID carries resourceVersion, which is useful only as
//     an optimistic-concurrency token — exactly what PutOptions.IfMatch
//     needs. PutValue sends it as metadata.resourceVersion, making the
//     write conditional, and maps the resulting 409 to ErrConflict.
//   - SecretVersion.CreatedAt is left zero on reads: resourceVersion
//     carries no timestamp and there is nothing to derive it from.
//   - SecretMetadata.CreatedAt comes from metadata.creationTimestamp.
//     UpdatedAt is derived from the newest metadata.managedFields[].time,
//     which a metadata-only response does include; treat it as
//     approximate, since it reflects the last field-manager write rather
//     than the last change to data.
//   - Checksum stays empty, as in the other connectors; the agent
//     computes it after GetValue.
//
// # Value shape
//
// A Secret holds a map of named entries. data is map[string][]byte and
// is the only read field; stringData is write-only and the server folds
// it into data, so whatever is written is read back the same single way
// by every other tool (kubectl, envFrom, secretKeyRef, a volume mount).
//
//   - GetValue returns a JSON bundle of the whole data map, one JSON
//     member per Secret key, with ContentType application/json. That
//     matches the Vault connector's convention.
//   - A data entry that is not valid UTF-8 cannot be carried in a JSON
//     string without encoding/json replacing bytes with U+FFFD, and
//     base64-ing just that entry would make it indistinguishable from a
//     text entry that happens to look like base64. GetValue refuses such
//     a secret with ErrBinaryValue rather than corrupt or disguise it.
//     This is a known limitation; the write path handles bytes (below).
//   - PutValue explodes a JSON-object bundle into one Secret key per
//     member, never a single synthetic key: envFrom on a bundled Secret
//     would otherwise yield one environment variable holding JSON
//     instead of the expected per-key variables. Member values that are
//     JSON strings, numbers or booleans are written as text through
//     stringData; a bundle with a nested object or array member is not
//     treated as a bundle.
//   - A value that is not a flat JSON object (a single blob, e.g. one
//     synced from AWS Secrets Manager) is written under one key,
//     ConfigValueKey. Valid UTF-8 goes to stringData; anything else goes
//     to data as raw []byte, which encoding/json base64-encodes exactly
//     once. The connector never base64-encodes a value itself: doing
//     both is the quiet, type-checking bug that makes every consumer
//     decode the value into base64 text.
//   - Secret keys must match ^[-._a-zA-Z0-9]+$, must not be "." or "..",
//     and must be at most 253 characters. A key that fails is refused,
//     not sanitized: a silently renamed key is a key the consuming Pod
//     cannot find. Label keys and values are validated the same way,
//     since a free-form catalog label does not always round-trip into a
//     Kubernetes label.
//
// # Scope
//
// SecretRef.Scope and ProviderScope.Scope are the namespace. An empty
// namespace would mean a cluster-wide list, which needs a ClusterRole
// over every Secret in the cluster, so New requires either
// ConfigNamespace or a non-empty ConfigNamespaceAllowlist, and every
// call resolves to one explicit namespace. This is the analogue of the
// AWS connector's tagFilter safety net.
//
// # Ownership
//
// Writes carry a fieldManager (ConfigFieldManager, default
// "secrets-bridge"). A Secret that this connector writes and that the
// controller also reconciles will fight over the object; decide
// ownership per secret before pointing both at one.
//
// # Threat model
//
// Kubernetes Secrets are stored unencrypted in etcd by default, anyone
// with API access can retrieve or modify one, and anyone who can create
// a Pod in a namespace — including indirectly, through a Deployment —
// can read every Secret in it. A Kubernetes Secret is a sync target,
// not a vault, and the approval workflow's guarantees stop at the
// namespace boundary.
package kubernetessecret

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/secrets-bridge/core/providers"
)

// Kind is the canonical provider name used during Registry lookups. It
// must stay "kubernetes": the control plane's provider_type CHECK
// constraint accepts that string.
const Kind = "kubernetes"

// Config keys recognised by New.
const (
	// ConfigAuthMethod selects how the client authenticates. The only
	// accepted value is "in-cluster", the default: the server comes from
	// KUBERNETES_SERVICE_HOST and _PORT and the credential from the
	// projected service account. Anything that would name another
	// destination or carry a credential is refused (refusedConfigKeys).
	ConfigAuthMethod = "authMethod"
	// ConfigNamespace is the default namespace for refs that carry no
	// Scope. Required unless ConfigNamespaceAllowlist is set.
	ConfigNamespace = "namespace"
	// ConfigNamespaceAllowlist restricts which namespaces any call may
	// reach. Accepts []string or []any of strings.
	ConfigNamespaceAllowlist = "namespaceAllowlist"
	// ConfigServiceAccountDir overrides ServiceAccountDir. For tests.
	ConfigServiceAccountDir = "serviceAccountDir"
	// ConfigFieldManager is the field manager recorded on writes.
	ConfigFieldManager = "fieldManager"
	// ConfigAnnotationAllowlist lists metadata.annotations keys allowed
	// to cross into SecretMetadata.Labels. Empty (the default) promotes
	// no annotation at all. kubectl.kubernetes.io/last-applied-configuration
	// is denied even when listed — see the package doc.
	ConfigAnnotationAllowlist = "annotationAllowlist"
	// ConfigValueKey is the single Secret key used for a value that is
	// not a flat JSON object bundle. Defaults to "value".
	ConfigValueKey = "valueKey"
	// ConfigTimeoutSeconds is the per-request timeout. Zero means 10s.
	ConfigTimeoutSeconds = "timeoutSeconds"
)

// refusedConfigKeys never come from config. Each one either names the
// destination or carries the credential sent to it; see
// ErrCredentialInConfig. They are refused rather than ignored, so an
// operator who sets one is told instead of quietly getting in-cluster.
var refusedConfigKeys = []string{
	"server", "token", "tokenFile", "caFile", "insecureHTTP",
	"bearerToken", "clientCertificate", "clientKey", "kubeconfig",
	"password", "username",
}

// Auth methods accepted by ConfigAuthMethod.
const (
	AuthInCluster = "in-cluster"
)

// ServiceAccountDir is where the kubelet mounts the pod's service
// account token, CA and namespace.
const ServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// lastAppliedConfigAnnotation holds the object configuration kubectl
// apply last sent, data and all. It never crosses into Labels.
const lastAppliedConfigAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// Accept headers. The two metadata media types deliberately carry NO
// trailing ", application/json" fallback: with one, a server that cannot
// serve PartialObjectMetadata returns the full Secret instead of 406,
// and the value reaches this process. Do not add one.
const (
	acceptJSON                      = "application/json"
	acceptPartialObjectMetadata     = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
	acceptPartialObjectMetadataList = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
)

// Response kinds asserted on metadata-only reads.
const (
	kindPartialObjectMetadata     = "PartialObjectMetadata"
	kindPartialObjectMetadataList = "PartialObjectMetadataList"
)

const (
	contentTypeJSON          = "application/json"
	contentTypeStrategicJSON = "application/strategic-merge-patch+json"
)

const (
	// maxSecretSize mirrors core/v1 MaxSecretSize.
	maxSecretSize = 1 << 20
	// listPageLimit is the page size of a metadata walk.
	listPageLimit = 500
	// maxListRestarts bounds how often an expired continue token may
	// restart a walk before the error is returned.
	maxListRestarts = 2
	// maxListPages stops a server that keeps handing back a continue
	// token from looping forever.
	maxListPages = 1000
	// defaultValueKey is the Secret key used for a non-bundle value.
	defaultValueKey = "value"
	// defaultFieldManager is recorded on every write.
	defaultFieldManager = "secrets-bridge"
	// maxKeyLength is the Kubernetes limit for a Secret data key.
	maxKeyLength = 253
	// maxLabelValueLength is the Kubernetes limit for a label value.
	maxLabelValueLength = 63
)

// Errors returned by this connector. None of them carries a secret
// value, a response body or a request URL; the text names the operation
// and the ref only.
var (
	// ErrInvalidName is returned, before any request is made, for a
	// namespace, secret name, data key, label key or label value that
	// Kubernetes would reject. The message says which part broke which
	// rule and never echoes the input.
	ErrInvalidName = errors.New("kubernetessecret: invalid name")
	// ErrNamespaceRequired is returned when neither the ref nor the
	// configuration names a namespace. An empty namespace would mean a
	// cluster-wide read.
	ErrNamespaceRequired = errors.New("kubernetessecret: a namespace is required")
	// ErrNamespaceNotAllowed is returned for a namespace outside
	// ConfigNamespaceAllowlist.
	ErrNamespaceNotAllowed = errors.New("kubernetessecret: namespace is not in the configured allowlist")
	// ErrVersionUnsupported is returned for a non-empty SecretRef.Version:
	// a Secret keeps no version history, so a pinned read cannot be
	// served and must not be silently answered with the current value.
	ErrVersionUnsupported = errors.New("kubernetessecret: a Kubernetes Secret keeps no version history, so a pinned version cannot be read")
	// ErrMetadataUnsupported is returned when the API server will not
	// serve a metadata-only response (406), or answers one with something
	// other than PartialObjectMetadata. It is fatal by design: the
	// alternative is a read that returns the value.
	ErrMetadataUnsupported = errors.New("kubernetessecret: the API server did not serve a metadata-only response")
	// ErrConflict is the PutOptions.IfMatch failure (409 Conflict). It is
	// deliberately distinct from providers.ErrNotFound.
	ErrConflict = errors.New("kubernetessecret: the secret changed since the version given in IfMatch")
	// ErrForbidden is a 401/403. The Role is wrong; this is never
	// reported as not-found.
	ErrForbidden = errors.New("kubernetessecret: the API server refused the request; check the Role bound to this service account")

	// ErrCredentialInConfig is returned by New when the config block
	// carries connection identity or credential material. The agent
	// builds a provider from a job payload's target_provider_config, so
	// a config that said both where to connect and what credential to
	// send would let a payload point this pod's own service account
	// token at a host of the caller's choosing. The credential comes
	// from the platform: the projected service account, nothing else.
	ErrCredentialInConfig = errors.New("kubernetessecret: connection identity and credential material are not accepted in config")
	// ErrInvalid is a 422: a rejected data key, a typed-Secret rule, or
	// another validation failure. It is never retried.
	ErrInvalid = errors.New("kubernetessecret: the API server rejected the object as invalid")
	// ErrImmutable is a 422 that names an immutable field. An immutable
	// Secret can only be changed by deleting and recreating it.
	ErrImmutable = errors.New("kubernetessecret: the secret is immutable; its data can only be changed by deleting and recreating it")
	// ErrTooLarge is the 1 MiB cap, refused locally or by the server (413).
	ErrTooLarge = errors.New("kubernetessecret: the secret exceeds the 1 MiB limit")
	// ErrBinaryValue is returned by GetValue for a data entry that is not
	// valid UTF-8 and so cannot be carried in the JSON bundle.
	ErrBinaryValue = errors.New("kubernetessecret: the secret holds an entry that is not valid UTF-8 text and cannot be returned as a JSON bundle")
	// ErrInvalidConfig is returned by New for an unusable Config.
	ErrInvalidConfig = errors.New("kubernetessecret: invalid configuration")
	// ErrNotInCluster is returned by New with authMethod=in-cluster
	// outside a pod.
	ErrNotInCluster = errors.New("kubernetessecret: not running in a cluster: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
	// ErrBadResponse is a body that is not the expected JSON.
	ErrBadResponse = errors.New("kubernetessecret: the API server response is not the expected JSON")
	// ErrResponseTooLarge is a response body over the limit.
	ErrResponseTooLarge = errors.New("kubernetessecret: the API server response is larger than the limit")
	// ErrTimeout is a request that ran out of time.
	ErrTimeout = errors.New("kubernetessecret: the request to the API server timed out")
	// ErrUnreachable is a request that got no response.
	ErrUnreachable = errors.New("kubernetessecret: the API server is unreachable")
	// ErrTLS is a server certificate that did not verify.
	ErrTLS = errors.New("kubernetessecret: TLS verification against the API server failed")
	// ErrTokenUnreadable is a bearer token file that cannot be read. It
	// never carries file content.
	ErrTokenUnreadable = errors.New("kubernetessecret: the bearer token file is unreadable")
	// ErrTokenEmpty is an empty, oversized or malformed token file.
	ErrTokenEmpty = errors.New("kubernetessecret: the bearer token file is empty or malformed")
)

// errTooManyPages stops an endless metadata walk.
var errTooManyPages = errors.New("kubernetessecret: the metadata walk did not finish within the page limit")

// Names of the parts reported by ErrInvalidName.
const (
	partNamespace = "namespace"
	partName      = "secret name"
	partKey       = "data key"
	partLabelKey  = "label key"
	partLabelVal  = "label value"
)

// Register wires the Kubernetes Secret factory into r under Kind. Call
// this from main during startup; the package does NOT register itself
// via init() to keep global state out of test binaries.
func Register(r *providers.Registry) {
	r.Register(Kind, New)
}

// kubeAPI is the small slice of the Kubernetes REST API that Provider
// calls: one method per HTTP verb it uses, with the Accept header passed
// explicitly so the metadata-only contract is visible at the call site
// and assertable by a fake. The real implementation is *restClient;
// unit tests inject a fake and never open a socket.
type kubeAPI interface {
	get(ctx context.Context, apiPath string, query url.Values, accept string, out any) error
	post(ctx context.Context, apiPath string, query url.Values, body []byte, out any) error
	patch(ctx context.Context, apiPath string, query url.Values, contentType string, body []byte, out any) error
}

// Provider is a Kubernetes core/v1 Secret backend speaking the
// metadata/value-split providers.Provider interface.
type Provider struct {
	api kubeAPI

	// namespace is the default namespace for refs with no Scope.
	namespace string
	// namespaceAllowlist, when non-empty, is the set of namespaces any
	// call may reach.
	namespaceAllowlist map[string]struct{}
	// annotationAllowlist is the set of annotation keys permitted to
	// cross into SecretMetadata.Labels. Empty promotes none.
	annotationAllowlist map[string]struct{}
	fieldManager        string
	valueKey            string
}

// New constructs a Provider backed by the real REST client. It opens no
// connection: a bad mount or an unusable server URL fails here, but the
// first request happens on the first call.
func New(_ context.Context, cfg providers.Config) (providers.Provider, error) {
	for _, k := range refusedConfigKeys {
		if _, ok := cfg[k]; ok {
			return nil, fmt.Errorf("%w: %q", ErrCredentialInConfig, k)
		}
	}
	saDir := stringFromCfg(cfg, ConfigServiceAccountDir)
	if saDir == "" {
		saDir = ServiceAccountDir
	}

	method := stringFromCfg(cfg, ConfigAuthMethod)
	if method == "" {
		method = AuthInCluster
	}

	var rc restConfig
	switch method {
	case AuthInCluster:
		c, err := inClusterConfig(os.LookupEnv, saDir)
		if err != nil {
			return nil, err
		}
		rc = c
	default:
		return nil, fmt.Errorf("%w: unsupported %s %q", ErrInvalidConfig, ConfigAuthMethod, method)
	}
	if secs := intFromCfg(cfg, ConfigTimeoutSeconds); secs > 0 {
		rc.Timeout = time.Duration(secs) * time.Second
	}

	nsAllow, err := readStringSet(cfg[ConfigNamespaceAllowlist], ConfigNamespaceAllowlist)
	if err != nil {
		return nil, err
	}
	for ns := range nsAllow {
		if err := validateNamespace(ns); err != nil {
			return nil, fmt.Errorf("%w: %s holds an invalid namespace: %w", ErrInvalidConfig, ConfigNamespaceAllowlist, err)
		}
	}
	annAllow, err := readStringSet(cfg[ConfigAnnotationAllowlist], ConfigAnnotationAllowlist)
	if err != nil {
		return nil, err
	}

	namespace := stringFromCfg(cfg, ConfigNamespace)
	if namespace == "" && method == AuthInCluster {
		namespace = readNamespaceFile(filepath.Join(saDir, "namespace"))
	}
	if namespace != "" {
		if err := validateNamespace(namespace); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalidConfig, ConfigNamespace, err)
		}
	} else if len(nsAllow) == 0 {
		return nil, fmt.Errorf("%w: set %s or %s; an empty namespace would list Secrets across the whole cluster: %w",
			ErrInvalidConfig, ConfigNamespace, ConfigNamespaceAllowlist, ErrNamespaceRequired)
	}

	valueKey := stringFromCfg(cfg, ConfigValueKey)
	if valueKey == "" {
		valueKey = defaultValueKey
	}
	if err := validateSecretKey(valueKey); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidConfig, ConfigValueKey, err)
	}
	fieldManager := stringFromCfg(cfg, ConfigFieldManager)
	if fieldManager == "" {
		fieldManager = defaultFieldManager
	}

	api, err := newRESTClient(rc)
	if err != nil {
		return nil, err
	}
	return &Provider{
		api:                 api,
		namespace:           namespace,
		namespaceAllowlist:  nsAllow,
		annotationAllowlist: annAllow,
		fieldManager:        fieldManager,
		valueKey:            valueKey,
	}, nil
}

// GetMetadata returns metadata for one Secret without reading its value.
// It issues exactly one request: a metadata-only GET with no fallback
// media type (see the package doc). A non-empty ref.Version is refused.
func (p *Provider) GetMetadata(ctx context.Context, ref providers.SecretRef) (providers.SecretMetadata, error) {
	ns, name, err := p.resolve(ref)
	if err != nil {
		return providers.SecretMetadata{}, err
	}
	if ref.Version != "" {
		return providers.SecretMetadata{}, fmt.Errorf("kubernetessecret: get metadata %s: %w", ref, ErrVersionUnsupported)
	}
	var resp partialObjectMetadata
	if err := p.api.get(ctx, secretPath(ns, name), nil, acceptPartialObjectMetadata, &resp); err != nil {
		return providers.SecretMetadata{}, apiError("get metadata", ref, err)
	}
	if resp.Kind != kindPartialObjectMetadata {
		return providers.SecretMetadata{}, fmt.Errorf("kubernetessecret: get metadata %s: %w", ref, ErrMetadataUnsupported)
	}
	return p.metadataFrom(ref, resp.Metadata), nil
}

// ListMetadata enumerates the Secrets of one namespace and returns one
// SecretMetadata per entry, without reading any value. Pagination is
// handled internally and the returned slice is fully materialized.
//
// scope.LabelSelector is pushed down to the API server as a labelSelector
// query parameter and applied again locally. scope.Scope is the
// namespace; an empty one falls back to the configured namespace and is
// refused if there is none.
func (p *Provider) ListMetadata(ctx context.Context, scope providers.ProviderScope) ([]providers.SecretMetadata, error) {
	ns, err := p.namespaceFor(scope.Scope)
	if err != nil {
		return nil, err
	}
	selector, err := labelSelectorQuery(scope.LabelSelector)
	if err != nil {
		return nil, err
	}
	ref := providers.SecretRef{Provider: Kind, Scope: ns}
	for attempt := 0; ; attempt++ {
		out, err := p.listOnce(ctx, ns, selector, scope.LabelSelector)
		if err == nil {
			return out, nil
		}
		// A continue token expires (default 5 minutes). The walk has to
		// start over; partial results are discarded.
		if isExpiredList(err) && attempt < maxListRestarts {
			continue
		}
		return nil, apiError("list metadata", ref, err)
	}
}

// listOnce walks every page of one namespace. A caller retries it when
// the continue token expired mid-walk.
func (p *Provider) listOnce(ctx context.Context, ns, selector string, want map[string]string) ([]providers.SecretMetadata, error) {
	var out []providers.SecretMetadata
	cont := ""
	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, errTooManyPages
		}
		q := url.Values{}
		q.Set("limit", strconv.Itoa(listPageLimit))
		if selector != "" {
			q.Set("labelSelector", selector)
		}
		if cont != "" {
			q.Set("continue", cont)
		}
		var resp partialObjectMetadataList
		if err := p.api.get(ctx, secretsPath(ns), q, acceptPartialObjectMetadataList, &resp); err != nil {
			return nil, err
		}
		if resp.Kind != kindPartialObjectMetadataList {
			return nil, ErrMetadataUnsupported
		}
		for _, item := range resp.Items {
			if item.Metadata.Name == "" {
				continue
			}
			itemNS := item.Metadata.Namespace
			if itemNS == "" {
				itemNS = ns
			}
			ref := providers.SecretRef{Provider: Kind, Scope: itemNS, Name: item.Metadata.Name}
			md := p.metadataFrom(ref, item.Metadata)
			// The selector is server-side; re-check it so a server that
			// ignored it cannot widen the listing.
			if !matchesAll(md.Labels, want) {
				continue
			}
			out = append(out, md)
		}
		if resp.Metadata.Continue == "" {
			return out, nil
		}
		cont = resp.Metadata.Continue
	}
}

// GetValue reads the Secret's data map and returns it as a JSON bundle,
// one member per key. Callers MUST NOT log the returned
// SecretValue.Bytes. A non-empty ref.Version is refused; a data entry
// that is not valid UTF-8 yields ErrBinaryValue (see the package doc).
func (p *Provider) GetValue(ctx context.Context, ref providers.SecretRef) (providers.SecretValue, error) {
	ns, name, err := p.resolve(ref)
	if err != nil {
		return providers.SecretValue{}, err
	}
	if ref.Version != "" {
		return providers.SecretValue{}, fmt.Errorf("kubernetessecret: get %s: %w", ref, ErrVersionUnsupported)
	}
	var resp secretObject
	if err := p.api.get(ctx, secretPath(ns, name), nil, acceptJSON, &resp); err != nil {
		return providers.SecretValue{}, apiError("get", ref, err)
	}
	bundle, err := bundleJSON(resp.Data)
	if err != nil {
		// err names no key and carries no bytes.
		return providers.SecretValue{}, fmt.Errorf("kubernetessecret: get %s: %w", ref, err)
	}
	return providers.SecretValue{
		Bytes:       bundle,
		ContentType: contentTypeJSON,
		// The same resourceVersion PutValue sends as IfMatch, so a
		// read-modify-write round-trips through one concept (agent#73).
		Version: providers.SecretVersion{ID: resp.Metadata.ResourceVersion},
	}, nil
}

// PutValue writes the value into the Secret's data map.
//
// The write is a strategic merge patch, whose maps merge per key: keys
// this call does not name survive, so no value is read on the write path.
// opts.IfMatch is sent as metadata.resourceVersion, which makes the
// update conditional and yields ErrConflict on a lost update. A patch
// that finds no Secret falls back to creating one, unless IfMatch was
// set — then the expected version is simply gone, which is a conflict.
//
// A flat JSON object is exploded into one Secret key per member; any
// other value is written under ConfigValueKey. See the package doc for
// the text/bytes split and why nothing is base64-encoded here.
func (p *Provider) PutValue(ctx context.Context, ref providers.SecretRef, value providers.SecretValue, opts providers.PutOptions) (providers.SecretVersion, error) {
	ns, name, err := p.resolve(ref)
	if err != nil {
		return providers.SecretVersion{}, err
	}
	if ref.Version != "" {
		// Pinning a write to a version is meaningless here; IfMatch is
		// the optimistic-concurrency control.
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: put %s: %w", ref, ErrVersionUnsupported)
	}
	labels, err := validateLabels(opts.Labels)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: put %s: %w", ref, err)
	}
	stringData, data, err := p.entriesFor(value)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: put %s: %w", ref, err)
	}
	if entriesSize(stringData, data) > maxSecretSize {
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: put %s: %w", ref, ErrTooLarge)
	}

	// metadata is sent only when there is something to say: an empty
	// object in a strategic merge patch is noise in the audit trail.
	var meta *objectMetaWrite
	if opts.IfMatch != "" || len(labels) > 0 {
		meta = &objectMetaWrite{ResourceVersion: opts.IfMatch, Labels: labels}
	}
	patch := secretWrite{
		Metadata:   meta,
		StringData: stringData,
		Data:       data,
	}
	body, err := json.Marshal(patch)
	if err != nil {
		// Cannot carry err: it can quote the value being marshalled.
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: put %s: the patch body could not be built", ref)
	}
	// The response is decoded into a metadata-only struct so the Secret
	// the API server echoes back, data included, is dropped at decode
	// time instead of being retained.
	var resp metadataOnly
	err = p.api.patch(ctx, secretPath(ns, name), p.writeQuery(), contentTypeStrategicJSON, body, &resp)
	if err == nil {
		return providers.SecretVersion{ID: resp.Metadata.ResourceVersion, CreatedAt: time.Now().UTC()}, nil
	}
	if !isStatus(err, http.StatusNotFound) {
		return providers.SecretVersion{}, apiError("put", ref, err)
	}
	if opts.IfMatch != "" {
		// The caller required a specific current version and there is no
		// secret at all: that is a lost update, not a first write.
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: put %s: %w", ref, ErrConflict)
	}

	create := secretWrite{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata:   &objectMetaWrite{Name: name, Namespace: ns, Labels: labels},
		Type:       "Opaque",
		StringData: stringData,
		Data:       data,
	}
	body, err = json.Marshal(create)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("kubernetessecret: create %s: the request body could not be built", ref)
	}
	resp = metadataOnly{}
	if err := p.api.post(ctx, secretsPath(ns), p.writeQuery(), body, &resp); err != nil {
		return providers.SecretVersion{}, apiError("create", ref, err)
	}
	return providers.SecretVersion{ID: resp.Metadata.ResourceVersion, CreatedAt: time.Now().UTC()}, nil
}

// writeQuery records the field manager on a write, so ownership of a
// Secret that something else also reconciles is at least visible in
// metadata.managedFields.
func (p *Provider) writeQuery() url.Values {
	q := url.Values{}
	q.Set("fieldManager", p.fieldManager)
	return q
}

// resolve validates a ref and returns the namespace and name to use.
func (p *Provider) resolve(ref providers.SecretRef) (string, string, error) {
	ns, err := p.namespaceFor(ref.Scope)
	if err != nil {
		return "", "", err
	}
	if err := validateSecretName(ref.Name); err != nil {
		return "", "", err
	}
	return ns, ref.Name, nil
}

// namespaceFor resolves a scope to one explicit namespace. An empty
// scope falls back to the configured namespace; there is deliberately no
// all-namespaces mode.
func (p *Provider) namespaceFor(scope string) (string, error) {
	ns := scope
	if ns == "" {
		ns = p.namespace
	}
	if ns == "" {
		return "", ErrNamespaceRequired
	}
	if err := validateNamespace(ns); err != nil {
		return "", err
	}
	if len(p.namespaceAllowlist) > 0 {
		if _, ok := p.namespaceAllowlist[ns]; !ok {
			return "", ErrNamespaceNotAllowed
		}
	}
	return ns, nil
}

// metadataFrom maps a PartialObjectMetadata's ObjectMeta onto
// SecretMetadata. See the package doc for why annotations are not
// promoted into Labels by default, why UpdatedAt is approximate and why
// Version.CreatedAt and Checksum stay empty.
func (p *Provider) metadataFrom(ref providers.SecretRef, meta objectMeta) providers.SecretMetadata {
	return providers.SecretMetadata{
		Ref: ref,
		Version: providers.SecretVersion{
			ID: meta.ResourceVersion,
			// CreatedAt stays zero: a resourceVersion carries no
			// timestamp and nothing else identifies when this revision
			// of the value was written.
		},
		Labels:    p.labelsFrom(meta),
		CreatedAt: meta.CreationTimestamp,
		UpdatedAt: newestManagedFieldTime(meta.ManagedFields),
		// Checksum is intentionally empty: a metadata-only read exposes
		// no content hash, and the agent fills this after GetValue.
	}
}

// labelsFrom copies metadata.labels, plus any annotation explicitly
// allowed by ConfigAnnotationAllowlist. A label and an annotation with
// the same key collide; the label wins. The last-applied-configuration
// annotation is dropped whatever the allowlist says: it holds the object
// configuration kubectl apply sent, which for a Secret includes the data.
func (p *Provider) labelsFrom(meta objectMeta) map[string]string {
	out := make(map[string]string, len(meta.Labels)+len(p.annotationAllowlist))
	if len(p.annotationAllowlist) > 0 {
		for k, v := range meta.Annotations {
			if k == lastAppliedConfigAnnotation {
				continue
			}
			if _, ok := p.annotationAllowlist[k]; !ok {
				continue
			}
			out[k] = v
		}
	}
	for k, v := range meta.Labels {
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// newestManagedFieldTime returns the latest managedFields[].time, the
// closest a metadata-only read gets to a last-modified stamp.
func newestManagedFieldTime(fields []managedField) time.Time {
	var newest time.Time
	for _, f := range fields {
		if f.Time.After(newest) {
			newest = f.Time
		}
	}
	return newest
}

// matchesAll reports whether every key/value in want is present in got
// with the same value. A nil/empty want matches anything.
func matchesAll(got, want map[string]string) bool {
	if len(want) == 0 {
		return true
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// labelSelectorQuery renders a LabelSelector as the API server's
// labelSelector parameter, with the keys sorted so the query is stable.
// Keys and values are validated first: an unchecked one could inject a
// separator and widen the selector.
func labelSelectorQuery(sel map[string]string) (string, error) {
	if len(sel) == 0 {
		return "", nil
	}
	keys := make([]string, 0, len(sel))
	for k := range sel {
		if err := validateLabelKey(k); err != nil {
			return "", err
		}
		if err := validateLabelValue(sel[k]); err != nil {
			return "", err
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+sel[k])
	}
	return strings.Join(parts, ","), nil
}

// entriesFor splits a value into the stringData and data maps of a
// write. Text goes to stringData, which the server folds into data, so
// the stored object stays legible; bytes go to data as a []byte that
// encoding/json base64-encodes exactly once. Nothing is encoded here.
func (p *Provider) entriesFor(value providers.SecretValue) (map[string]string, map[string][]byte, error) {
	if bundle, ok := bundleEntries(value.Bytes); ok {
		stringData := make(map[string]string, len(bundle))
		for k, v := range bundle {
			if err := validateSecretKey(k); err != nil {
				return nil, nil, err
			}
			stringData[k] = v
		}
		return stringData, nil, nil
	}
	if utf8.Valid(value.Bytes) {
		return map[string]string{p.valueKey: string(value.Bytes)}, nil, nil
	}
	return nil, map[string][]byte{p.valueKey: value.Bytes}, nil
}

// entriesSize approximates the stored size against MaxSecretSize.
func entriesSize(stringData map[string]string, data map[string][]byte) int {
	total := 0
	for k, v := range stringData {
		total += len(k) + len(v)
	}
	for k, v := range data {
		total += len(k) + len(v)
	}
	return total
}

// bundleEntries reports whether raw is a flat JSON object whose members
// are all scalars, and if so returns them as text. A nested object or
// array member means the value is a document in its own right, not a
// bundle of Secret keys, and is written under one key instead.
func bundleEntries(raw []byte) (map[string]string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return nil, false
	}
	if dec.More() {
		return nil, false
	}
	if len(obj) == 0 {
		return nil, false
	}
	out := make(map[string]string, len(obj))
	for k, member := range obj {
		s, ok := scalarText(member)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

// scalarText renders a JSON scalar as the text to store. Strings are
// unquoted; numbers and booleans keep their JSON spelling. null, objects
// and arrays are not scalars.
func scalarText(member json.RawMessage) (string, bool) {
	t := bytes.TrimSpace(member)
	if len(t) == 0 {
		return "", false
	}
	switch t[0] {
	case '"':
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return "", false
		}
		return s, true
	case '{', '[', 'n':
		return "", false
	default:
		return string(t), true
	}
}

// bundleJSON renders a Secret's data map as the JSON bundle GetValue
// returns. encoding/json has already base64-decoded each entry into
// bytes; re-encoding them as JSON strings is only safe for valid UTF-8,
// so anything else is refused rather than corrupted or quietly
// base64-ed back (see ErrBinaryValue).
func bundleJSON(data map[string][]byte) ([]byte, error) {
	out := make(map[string]string, len(data))
	for k, v := range data {
		if !utf8.Valid(v) {
			return nil, ErrBinaryValue
		}
		out[k] = string(v)
	}
	payload, err := json.Marshal(out)
	if err != nil {
		// Never wrap err: a marshal error can quote the input.
		return nil, ErrBadResponse
	}
	return payload, nil
}

// apiError maps a transport or status error onto this connector's
// sentinels. The text names the operation and the ref; no response body,
// URL or value is carried through.
func apiError(op string, ref providers.SecretRef, err error) error {
	var se *statusError
	if errors.As(err, &se) {
		switch se.Code {
		case http.StatusNotFound:
			return fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, ErrForbidden)
		case http.StatusConflict:
			return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, ErrConflict)
		case http.StatusNotAcceptable:
			return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, ErrMetadataUnsupported)
		case http.StatusRequestEntityTooLarge:
			return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, ErrTooLarge)
		case http.StatusUnprocessableEntity:
			if se.immutable() {
				return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, ErrImmutable)
			}
			return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, ErrInvalid)
		}
	}
	return fmt.Errorf("kubernetessecret: %s %s: %w", op, ref, err)
}

// isStatus reports whether err is an API status error with code.
func isStatus(err error, code int) bool {
	var se *statusError
	return errors.As(err, &se) && se.Code == code
}

// isExpiredList reports whether err is the 410 Gone a stale continue
// token produces mid-walk.
func isExpiredList(err error) bool {
	var se *statusError
	return errors.As(err, &se) && (se.Code == http.StatusGone || se.Reason == "Expired")
}

// secretPath is the API path of one Secret. Both parts are validated
// against the Kubernetes name charset before they get here, so neither
// can carry a separator or an escape.
func secretPath(ns, name string) string {
	return secretsPath(ns) + "/" + name
}

// secretsPath is the API path of a namespace's Secret collection.
func secretsPath(ns string) string {
	return "/api/v1/namespaces/" + ns + "/secrets"
}

// --- wire types -------------------------------------------------------
//
// Each struct holds only the fields this connector uses, so everything
// else in a response, a Secret's data map included, is dropped by
// encoding/json at decode time instead of being retained.

type objectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid"`
	ResourceVersion   string            `json:"resourceVersion"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
	Labels            map[string]string `json:"labels"`
	Annotations       map[string]string `json:"annotations"`
	ManagedFields     []managedField    `json:"managedFields"`
}

type managedField struct {
	Manager string    `json:"manager"`
	Time    time.Time `json:"time"`
}

type listMeta struct {
	ResourceVersion string `json:"resourceVersion"`
	Continue        string `json:"continue"`
}

type partialObjectMetadata struct {
	Kind       string     `json:"kind"`
	APIVersion string     `json:"apiVersion"`
	Metadata   objectMeta `json:"metadata"`
}

type partialObjectMetadataList struct {
	Kind       string                  `json:"kind"`
	APIVersion string                  `json:"apiVersion"`
	Metadata   listMeta                `json:"metadata"`
	Items      []partialObjectMetadata `json:"items"`
}

// secretObject is the value-bearing read. Only GetValue decodes one.
type secretObject struct {
	Kind     string            `json:"kind"`
	Metadata objectMeta        `json:"metadata"`
	Type     string            `json:"type"`
	Data     map[string][]byte `json:"data"`
}

// metadataOnly decodes a write response without its data map.
type metadataOnly struct {
	Kind     string     `json:"kind"`
	Metadata objectMeta `json:"metadata"`
}

type objectMetaWrite struct {
	Name            string            `json:"name,omitempty"`
	Namespace       string            `json:"namespace,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
}

// secretWrite is both the strategic merge patch and the create body.
// Data is map[string][]byte so encoding/json base64-encodes each entry
// exactly once; this package never encodes one itself.
type secretWrite struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Metadata   *objectMetaWrite  `json:"metadata,omitempty"`
	Type       string            `json:"type,omitempty"`
	StringData map[string]string `json:"stringData,omitempty"`
	Data       map[string][]byte `json:"data,omitempty"`
}

// --- validation -------------------------------------------------------
//
// Everything that reaches a URL path, a Secret key or a label is checked
// against the Kubernetes rules first and refused, never repaired. A
// renamed key is a key the consuming Pod cannot find, and a repaired
// name is a request against an object the caller did not ask for. The
// messages name the part and the rule, never the input.

// invalidName wraps ErrInvalidName with the part and the rule it broke.
func invalidName(part, problem string) error {
	return fmt.Errorf("%w: %s %s", ErrInvalidName, part, problem)
}

// validateNamespace checks a DNS-1123 label: Kubernetes namespaces are
// at most 63 characters of lowercase alphanumerics and "-".
func validateNamespace(ns string) error {
	if ns == "" {
		return invalidName(partNamespace, "is empty")
	}
	if len(ns) > 63 {
		return invalidName(partNamespace, "is longer than 63 characters")
	}
	if !isDNSLabel(ns) {
		return invalidName(partNamespace, "is not a DNS-1123 label (lowercase alphanumerics and \"-\", starting and ending alphanumeric)")
	}
	return nil
}

// validateSecretName checks a DNS-1123 subdomain: at most 253
// characters of lowercase alphanumerics, "-" and ".", each dot-separated
// part a DNS label.
func validateSecretName(name string) error {
	if name == "" {
		return invalidName(partName, "is empty")
	}
	if len(name) > 253 {
		return invalidName(partName, "is longer than 253 characters")
	}
	for _, part := range strings.Split(name, ".") {
		if !isDNSLabel(part) {
			return invalidName(partName, "is not a DNS-1123 subdomain (lowercase alphanumerics, \"-\" and \".\")")
		}
	}
	return nil
}

// validateSecretKey checks a Secret data key: ^[-._a-zA-Z0-9]+$, at most
// 253 characters, and never "." or "..".
func validateSecretKey(key string) error {
	if key == "" {
		return invalidName(partKey, "is empty")
	}
	if len(key) > maxKeyLength {
		return invalidName(partKey, "is longer than 253 characters")
	}
	if key == "." || key == ".." {
		return invalidName(partKey, "is \".\" or \"..\"")
	}
	for i := 0; i < len(key); i++ {
		if !isKeyByte(key[i]) {
			return invalidName(partKey, "has a character outside [-._a-zA-Z0-9]")
		}
	}
	return nil
}

// validateLabels checks every key and value and returns a copy, or nil
// when there is nothing to write. A label that Kubernetes would reject
// is refused here rather than trimmed to fit: a truncated label value is
// a different label.
func validateLabels(labels map[string]string) (map[string]string, error) {
	if len(labels) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if err := validateLabelKey(k); err != nil {
			return nil, err
		}
		if err := validateLabelValue(v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// validateLabelKey checks an optional DNS-subdomain prefix, a "/" and a
// name part of at most 63 characters.
func validateLabelKey(key string) error {
	if key == "" {
		return invalidName(partLabelKey, "is empty")
	}
	name := key
	if i := strings.IndexByte(key, '/'); i >= 0 {
		prefix := key[:i]
		name = key[i+1:]
		if prefix == "" || len(prefix) > 253 {
			return invalidName(partLabelKey, "has an empty or over-long prefix before \"/\"")
		}
		for _, part := range strings.Split(prefix, ".") {
			if !isDNSLabel(part) {
				return invalidName(partLabelKey, "has a prefix that is not a DNS subdomain")
			}
		}
		if strings.Contains(name, "/") {
			return invalidName(partLabelKey, "has more than one \"/\"")
		}
	}
	if name == "" {
		return invalidName(partLabelKey, "has an empty name after \"/\"")
	}
	if len(name) > maxLabelValueLength {
		return invalidName(partLabelKey, "has a name part longer than 63 characters")
	}
	if !isQualifiedName(name) {
		return invalidName(partLabelKey, "has a name part outside [-._A-Za-z0-9] or not starting and ending alphanumeric")
	}
	return nil
}

// validateLabelValue checks the label value rules: at most 63
// characters, alphanumerics with "-", "_" and "." inside. Empty is
// allowed, as in Kubernetes.
func validateLabelValue(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > maxLabelValueLength {
		return invalidName(partLabelVal, "is longer than 63 characters")
	}
	if !isQualifiedName(v) {
		return invalidName(partLabelVal, "is outside [-._A-Za-z0-9] or does not start and end alphanumeric")
	}
	return nil
}

func isDNSLabel(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if i == 0 || i == len(s)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isQualifiedName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.':
			if i == 0 || i == len(s)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isKeyByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '-' || c == '_' || c == '.':
		return true
	}
	return false
}

// --- config helpers ---------------------------------------------------

func stringFromCfg(cfg providers.Config, key string) string {
	if v, ok := cfg[key].(string); ok {
		return v
	}
	return ""
}

func intFromCfg(cfg providers.Config, key string) int {
	switch v := cfg[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}

// readStringSet accepts []string or []any of strings (the latter is what
// comes out of a JSON or YAML unmarshal) and returns a set. nil, absent
// and empty all mean "unset". A non-string element fails loudly so a
// typo in chart values does not silently turn a safety net into a no-op.
func readStringSet(raw any, key string) (map[string]struct{}, error) {
	if raw == nil {
		return nil, nil
	}
	var items []string
	switch v := raw.(type) {
	case []string:
		items = v
	case []any:
		items = make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("%w: %s must be a list of strings, got an element of type %T", ErrInvalidConfig, key, e)
			}
			items = append(items, s)
		}
	default:
		return nil, fmt.Errorf("%w: %s must be a list of strings, got %T", ErrInvalidConfig, key, raw)
	}
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		if s == "" {
			return nil, fmt.Errorf("%w: %s holds an empty entry", ErrInvalidConfig, key)
		}
		out[s] = struct{}{}
	}
	return out, nil
}

// readNamespaceFile returns the pod's own namespace, or "" when the file
// is missing or does not hold a valid namespace.
func readNamespaceFile(path string) string {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is derived from the service account dir
	if err != nil {
		return ""
	}
	ns := strings.TrimSpace(string(raw))
	if validateNamespace(ns) != nil {
		return ""
	}
	return ns
}

// --- REST client ------------------------------------------------------

const (
	defaultTimeout = 10 * time.Second
	// defaultMaxBodyBytes caps a response body. A Secret is capped at
	// 1 MiB and a metadata page at 500 entries, so this is generous.
	defaultMaxBodyBytes = 8 << 20
	// tokenMaxAge bounds how long a token read from file is reused even
	// when the file looks unchanged. Projected service account tokens
	// rotate in place; the stat check catches that and this is the
	// backstop.
	tokenMaxAge   = time.Minute
	maxTokenBytes = 64 << 10
	userAgent     = "secrets-bridge-core"
)

// errRedirect refuses a redirect from the API server: following one
// could send the bearer token somewhere else.
var errRedirect = errors.New("kubernetessecret: the API server returned a redirect, which is not followed")

// restConfig describes how to reach one API server.
type restConfig struct {
	// Server is the API server origin; a path, query or userinfo is
	// refused so the path the client builds is the API path itself.
	Server string
	// CAFile, when set, is the only trust anchor for the server
	// certificate. Empty means the system roots.
	CAFile string
	// TokenFile holds a bearer token, re-read when it changes.
	TokenFile string
	// Token is a static bearer token. Dev only.
	Token string
	// AllowInsecureHTTP permits http://. Dev only.
	AllowInsecureHTTP bool
	// Timeout per request. Zero means defaultTimeout.
	Timeout time.Duration
}

// inClusterConfig builds the configuration a pod uses to reach its own
// API server: the service host and port from the environment, and the
// token and CA the kubelet mounted. getenv is a parameter so tests do
// not have to touch the process environment.
func inClusterConfig(getenv func(string) (string, bool), saDir string) (restConfig, error) {
	host, _ := getenv("KUBERNETES_SERVICE_HOST")
	port, _ := getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return restConfig{}, ErrNotInCluster
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return restConfig{}, fmt.Errorf("%w: KUBERNETES_SERVICE_PORT is not a port number", ErrInvalidConfig)
	}
	if net.ParseIP(host) == nil && !isHostname(host) {
		return restConfig{}, fmt.Errorf("%w: KUBERNETES_SERVICE_HOST is not a host name or IP address", ErrInvalidConfig)
	}
	return restConfig{
		Server:    "https://" + net.JoinHostPort(host, port),
		CAFile:    filepath.Join(saDir, "ca.crt"),
		TokenFile: filepath.Join(saDir, "token"),
	}, nil
}

func isHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

// tokenSource reads a bearer token from a file and re-reads it when the
// file changes. The kubelet rotates a projected token with an atomic
// symlink swap, which changes what os.Stat reports; the maximum age
// forces a re-read regardless.
type tokenSource struct {
	path   string
	maxAge time.Duration
	now    func() time.Time

	mu     sync.Mutex
	token  string
	mod    time.Time
	size   int64
	readAt time.Time
}

func newTokenSource(path string, maxAge time.Duration) *tokenSource {
	if maxAge <= 0 {
		maxAge = tokenMaxAge
	}
	return &tokenSource{path: path, maxAge: maxAge, now: time.Now}
}

// Token returns the current token, re-reading the file when it changed
// or the cached copy is older than maxAge.
func (t *tokenSource) Token() (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fi, err := os.Stat(t.path)
	if err != nil {
		return "", ErrTokenUnreadable
	}
	now := t.now()
	if t.token != "" && fi.ModTime().Equal(t.mod) && fi.Size() == t.size && now.Sub(t.readAt) < t.maxAge {
		return t.token, nil
	}
	f, err := os.Open(t.path) // #nosec G304 -- path comes from configuration, not from a request
	if err != nil {
		return "", ErrTokenUnreadable
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil {
		return "", ErrTokenUnreadable
	}
	tok := bytes.TrimSpace(raw)
	if len(tok) == 0 || len(raw) > maxTokenBytes || bytes.ContainsAny(tok, "\r\n") {
		return "", ErrTokenEmpty
	}
	t.token = string(tok)
	t.mod = fi.ModTime()
	t.size = fi.Size()
	t.readAt = now
	return t.token, nil
}

// restClient performs requests against one API server. It is the real
// kubeAPI.
type restClient struct {
	base    *url.URL
	http    *http.Client
	token   func() (string, error)
	maxBody int64
}

// newRESTClient validates cfg and builds a client. The CA file and the
// token file are read once, so a bad mount fails at startup rather than
// on the first secret.
func newRESTClient(cfg restConfig) (*restClient, error) {
	base, err := parseServer(cfg.Server, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile) // #nosec G304 -- path comes from configuration
		if err != nil {
			return nil, fmt.Errorf("%w: the CA file is unreadable", ErrInvalidConfig)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%w: the CA file holds no usable certificates", ErrInvalidConfig)
		}
		// The mounted CA is the exclusive trust anchor, not an addition
		// to the system roots.
		tlsCfg.RootCAs = pool
	}

	var token func() (string, error)
	switch {
	case cfg.TokenFile != "":
		ts := newTokenSource(cfg.TokenFile, tokenMaxAge)
		if _, err := ts.Token(); err != nil {
			return nil, err
		}
		token = ts.Token
	case cfg.Token != "":
		static := cfg.Token
		token = func() (string, error) { return static, nil }
	default:
		return nil, fmt.Errorf("%w: a bearer token or token file is required", ErrInvalidConfig)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &restClient{
		base: base,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errRedirect
			},
		},
		token:   token,
		maxBody: defaultMaxBodyBytes,
	}, nil
}

// parseServer accepts a bare origin. A path prefix, query, fragment or
// userinfo is refused.
func parseServer(raw string, allowHTTP bool) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: %s is required", ErrInvalidConfig, "the API server URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse quotes its input; keep only the fact.
		return nil, fmt.Errorf("%w: %s is not a valid URL", ErrInvalidConfig, "the API server URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, fmt.Errorf("%w: %s uses plain http://", ErrInvalidConfig, "the API server URL")
		}
	default:
		return nil, fmt.Errorf("%w: %s must be an https:// URL", ErrInvalidConfig, "the API server URL")
	}
	switch {
	case u.Host == "":
		return nil, fmt.Errorf("%w: %s has no host", ErrInvalidConfig, "the API server URL")
	case u.User != nil:
		return nil, fmt.Errorf("%w: %s must not carry credentials", ErrInvalidConfig, "the API server URL")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, fmt.Errorf("%w: %s must not carry a query or fragment", ErrInvalidConfig, "the API server URL")
	case u.Opaque != "", u.Path != "" && u.Path != "/":
		return nil, fmt.Errorf("%w: %s must be an origin with no path", ErrInvalidConfig, "the API server URL")
	}
	return &url.URL{Scheme: strings.ToLower(u.Scheme), Host: u.Host}, nil
}

func (c *restClient) get(ctx context.Context, apiPath string, query url.Values, accept string, out any) error {
	return c.do(ctx, http.MethodGet, apiPath, query, accept, "", nil, out)
}

func (c *restClient) post(ctx context.Context, apiPath string, query url.Values, body []byte, out any) error {
	return c.do(ctx, http.MethodPost, apiPath, query, acceptJSON, contentTypeJSON, body, out)
}

func (c *restClient) patch(ctx context.Context, apiPath string, query url.Values, contentType string, body []byte, out any) error {
	return c.do(ctx, http.MethodPatch, apiPath, query, acceptJSON, contentType, body, out)
}

// do issues one request and decodes the response into out. Errors never
// carry the URL, the query, the request body or the response body: the
// path names the namespace and the secret, and a body can hold a value.
func (c *restClient) do(ctx context.Context, method, apiPath string, query url.Values, accept, contentType string, body []byte, out any) error {
	u := *c.base
	u.Path = apiPath
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return fmt.Errorf("%w: the request could not be built", ErrInvalidConfig)
	}
	tok, err := c.token()
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", accept)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return transportError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return transportError(ctx, err)
	}
	if int64(len(raw)) > c.maxBody {
		return ErrResponseTooLarge
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return newStatusError(resp.StatusCode, raw)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		// A json error quotes the input, which here is an API response
		// that may hold a value. Report only the kind of failure.
		return ErrBadResponse
	}
	return nil
}

// transportError reduces a client error to a sentinel. *url.Error quotes
// the full URL, including the namespace and the secret name, so it is
// never returned.
func transportError(ctx context.Context, err error) error {
	var unknownCA x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	var verifyErr *tls.CertificateVerificationError
	var ne net.Error
	switch {
	case errors.Is(err, errRedirect):
		return errRedirect
	case errors.Is(err, ErrTokenUnreadable):
		return ErrTokenUnreadable
	case errors.Is(err, ErrTokenEmpty):
		return ErrTokenEmpty
	case errors.Is(err, context.Canceled), ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ErrTimeout
	case errors.As(err, &unknownCA), errors.As(err, &hostErr), errors.As(err, &invalidCert), errors.As(err, &verifyErr):
		return ErrTLS
	case errors.As(err, &ne) && ne.Timeout():
		return ErrTimeout
	}
	return ErrUnreachable
}

// statusCause is one entry of a metav1.Status details.causes list,
// reduced to the two token fields. The human message is never kept: for
// a validation failure it can quote the rejected field's content.
type statusCause struct {
	Reason string
	Field  string
}

// statusError is a non-2xx response. Reason is the metav1.Status reason
// token when the body carried one; the message never is.
type statusError struct {
	Code   int
	Reason string
	Causes []statusCause
}

func (e *statusError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("the API server returned %d (%s)", e.Code, e.Reason)
	}
	return fmt.Sprintf("the API server returned %d", e.Code)
}

// immutable reports whether a 422 named an immutable field. The
// apiserver reports a write to an immutable Secret as a forbidden value
// on the data field, so that pair is the signal. It is a heuristic over
// token fields only, and a false negative just surfaces as ErrInvalid —
// both are terminal, neither is retried.
func (e *statusError) immutable() bool {
	for _, c := range e.Causes {
		if c.Reason != "FieldValueForbidden" {
			continue
		}
		switch c.Field {
		case "data", "stringData", "immutable":
			return true
		}
	}
	return false
}

// newStatusError decodes the reason and cause tokens of a metav1.Status
// body. Every token is charset-filtered and length-capped, so nothing
// from the body reaches a log verbatim.
func newStatusError(code int, body []byte) *statusError {
	se := &statusError{Code: code}
	var st struct {
		Kind    string `json:"kind"`
		Reason  string `json:"reason"`
		Details struct {
			Causes []struct {
				Reason string `json:"reason"`
				Field  string `json:"field"`
			} `json:"causes"`
		} `json:"details"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(body), &st); err != nil || st.Kind != "Status" {
		return se
	}
	se.Reason = safeToken(st.Reason, 64)
	for i, c := range st.Details.Causes {
		if i >= 8 {
			break
		}
		se.Causes = append(se.Causes, statusCause{
			Reason: safeToken(c.Reason, 64),
			Field:  safeToken(c.Field, 64),
		})
	}
	return se
}

// safeToken returns s when it is shaped like a Kubernetes reason or
// field token, and "" when it is not. Dropping the whole token is the
// point: filtering the offending characters out instead would keep the
// rest, so a body whose reason is `Invalid value: "hunter2"` would still
// put hunter2 in a log line.
func safeToken(s string, max int) string {
	if s == "" || len(s) > max {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == '_' || c == '[' || c == ']':
		default:
			return ""
		}
	}
	return s
}
