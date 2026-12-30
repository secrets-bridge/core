// Package gcpsecretmanager implements providers.Provider against Google
// Cloud Secret Manager, both the global service and the regional
// service (secretmanager.<location>.rep.googleapis.com).
//
// Auth: Application Default Credentials. The connector configures no
// credentials of its own, so the search order is the SDK's: whatever
// GOOGLE_APPLICATION_CREDENTIALS names (a key-less Workload Identity
// Federation credential configuration, or a service account key file
// in dev), then the metadata server's attached service account.
// Workload Identity Federation is the production path for the agent:
// on GKE the metadata server answers directly and no connector config
// is needed at all, and on EKS or on-prem a projected
// serviceAccountToken is exchanged through the credential
// configuration file for short-lived Google credentials, optionally
// impersonating a service account so one federated identity can reach
// secrets across projects. Impersonation is declared in that
// credential configuration (gcloud iam workload-identity-pools
// create-cred-config --service-account), not here: this package
// deliberately exposes no credential config keys, since the two the
// SDK offers for that (option.WithCredentialsFile and
// option.ImpersonateCredentials) are both deprecated, the first for
// being a key-file foot-gun.
//
// Metadata vs. value split:
//   - GetMetadata calls GetSecret and GetSecretVersion. Neither
//     response carries a payload field; no value is read.
//   - ListMetadata pages through ListSecrets and returns one
//     SecretMetadata per entry without touching values.
//   - GetValue calls AccessSecretVersion, the only RPC in the API that
//     returns secret data — only the agent should invoke this.
//   - PutValue calls AddSecretVersion, falling back to CreateSecret +
//     AddSecretVersion when the secret does not exist yet.
//
// This is the one provider where the split is enforceable by the
// provider itself rather than only by connector discipline:
// roles/secretmanager.viewer grants secrets.get, secrets.list,
// versions.get and versions.list but NOT versions.access, while
// roles/secretmanager.secretAccessor grants versions.access alone. A
// control plane identity holding only viewer is physically unable to
// read a value.
//
// Names:
//   - A Secret Manager secret ID may contain letters, digits, "-" and
//     "_" only, up to 255 characters. There is no path separator, so
//     AWS-style names ("/team-alpha/staging/api-key") and
//     Vault-style paths ("team-alpha/staging/db") have no
//     representation here. A SecretRef.Name
//     that is not a valid secret ID is refused with ErrInvalidName
//     before any request is made, following the Vault connector's
//     validate-never-clean posture; mapping such a name is the control
//     plane's job, not this connector's.
//   - Scope is the GCP project, not a path prefix, so there is no
//     kvPrefix/namePrefix analogue. SecretRef.Scope and
//     ProviderScope.Scope override ConfigProject when set.
//
// Value shape:
//   - SecretPayload carries one field, bytes, with no text/binary
//     discriminator, so the class of bug core#32 fixed in the AWS
//     connector cannot recur: there is no second field a write could
//     silently move a value into, and every other consumer (gcloud,
//     the Console, Config Connector) reads the same bytes. PutValue
//     therefore needs none of the currentField/fieldFor machinery and
//     writes UTF-8 text and arbitrary binary through the same path.
//   - GetValue sniffs the bytes and reports ContentType "text/plain" for
//     every value: the API has nowhere to store one, so a ContentType
//     passed to PutValue does not survive a round trip.
//   - Payloads are capped at 64 KiB. A larger value is refused with
//     ErrValueTooLarge rather than sent for the service to reject.
//
// Notes and limitations:
//   - The Checksum field on SecretMetadata stays empty here.
//     SecretVersion exposes clientSpecifiedPayloadChecksum (a bool) but
//     not the crc32c value, so there is no content hash to report; the
//     agent computes it after GetValue.
//   - GetMetadata costs two RPCs. The Secret resource has no
//     current-version pointer, so the version has to be fetched
//     separately. ListMetadata leaves SecretMetadata.Version empty for
//     the same reason: filling it would cost one GetSecretVersion per
//     row. That matches the AWS connector but differs from GetMetadata
//     on this same provider.
//   - PutOptions.IfMatch is refused with ErrIfMatchUnsupported.
//     AddSecretVersion takes a payload and nothing else — there is no
//     etag or precondition on the write path — and emulating one with
//     a pre-flight read would be racy. Failing loudly beats dropping
//     the field silently.
//   - PutOptions.Labels are applied only when PutValue creates the
//     secret. Relabelling an existing secret needs UpdateSecret with a
//     field mask, which this connector does not call.
//   - An empty SecretRef.Version resolves to the "latest" alias, which
//     tracks the most recently CREATED version, not the most recently
//     enabled one. A secret whose newest version was disabled or
//     destroyed therefore fails rather than falling back to an older
//     enabled version; resolving that would cost an extra
//     ListSecretVersions RPC on every read.
//   - Only codes.NotFound is mapped to providers.ErrNotFound. The
//     status returned when accessing a DISABLED or DESTROYED version
//     is not documented by the vendor and is deliberately not guessed
//     into an errors.Is branch; such a call surfaces the provider's own
//     error. Confirm it against a live project before mapping it.
//   - A NotFound from the version leg of GetMetadata is treated as "no
//     current version" when SecretRef.Version is empty: a secret with
//     zero versions still returns its metadata. A pinned
//     SecretRef.Version that does not resolve is ErrNotFound.
//
// Labels trust boundary:
//   - GetMetadata and ListMetadata copy Secret.labels into
//     SecretMetadata.Labels (see that field's doc comment in
//     providers.SecretMetadata for the general contract). Labels are
//     operator-supplied, and the control plane persists them verbatim
//     and returns them from GET /secrets, so whatever an operator puts
//     on a secret becomes catalog-visible to anyone who can read that
//     endpoint. Label keys and values are capped at 63 characters each
//     and 64 per secret, which bounds the exposure.
//   - Secret.annotations are NOT copied unless ConfigAnnotations is
//     set. Annotations hold up to 16 KiB of free-form operator prose
//     per secret, a materially larger surface to push across that
//     boundary than 64 short labels. ConfigLabelAllowlist restricts
//     which keys may cross, for either source.
//   - This connector never copies secret DATA into Labels.
//
// Discovery filtering:
//   - ProviderScope.LabelSelector and ConfigLabelFilter are pushed
//     server-side as a ListSecrets filter ("labels.k=\"v\" AND ...")
//     where that is exact, and are ALWAYS applied again to the
//     returned rows. The post-filter is the authoritative one: the
//     pushdown is skipped (correctness unaffected, one more page of
//     rows over the wire) when annotations are enabled, since an
//     annotation key cannot be expressed as a labels.k term, or when a
//     key or value falls outside the characters that are safe to embed
//     in the filter grammar.
//
// Test seams: this package has two, not one. The five value- and
// metadata-level RPCs sit behind gcpSMClient, whose signatures match
// the gapic client exactly so *secretmanager.Client satisfies it with
// no adapter. ListSecrets could not join them: it returns a concrete
// *secretmanager.SecretIterator whose pageInfo and nextFunc fields are
// unexported, so a test cannot build a working one. Paging therefore
// goes through the separate listSecretsPage seam, whose production
// implementation drives the iterator through iterator.NewPager. Do not
// try to collapse the two.
package gcpsecretmanager

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	secretmanagerpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	gax "github.com/googleapis/gax-go/v2"
	"github.com/googleapis/gax-go/v2/apierror"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/secrets-bridge/core/providers"
)

// Kind is the canonical provider name used during Registry lookups.
const Kind = "gcp-sm"

// Config keys recognised by New.
// Content types GetValue reports. The API stores none, so the bytes are
// sniffed. These two strings are the ones awssecretsmanager.fieldFor
// reads to choose SecretString or SecretBinary, so reporting the binary
// one for text would make a copy to AWS unreadable (core#32).
const (
	textContentType   = "text/plain"
	binaryContentType = "application/octet-stream"
)

const (
	// ConfigProject is the GCP project that holds the secrets. Used
	// when a SecretRef.Scope or ProviderScope.Scope is empty; a
	// non-empty scope wins. One of the two is required.
	ConfigProject = "project"
	// ConfigLocation selects the regional service. Empty means the
	// global service. Setting it switches three things together: the
	// endpoint defaults to secretmanager.<location>.rep.googleapis.com,
	// resource names gain a locations/<location> segment, and
	// CreateSecret omits the replication policy the global service
	// requires.
	ConfigLocation = "location"
	// ConfigEndpoint overrides the service endpoint. Wins over the
	// endpoint derived from ConfigLocation. Also how a test points the
	// client at a local fake.
	ConfigEndpoint = "endpoint"
	// ConfigReplication is the replication policy CreateSecret applies
	// to a secret this connector creates: "automatic" (the default) or
	// "user-managed", which requires ConfigReplicaLocations. Ignored
	// when ConfigLocation is set, as regional secrets have none.
	// Replication is immutable, so this never affects a secret that
	// already exists.
	ConfigReplication = "replication"
	// ConfigReplicaLocations lists the locations a user-managed secret
	// replicates to. Accepts []string or []any of strings.
	ConfigReplicaLocations = "replicaLocations"
	// ConfigAnnotations opts into copying Secret.annotations into
	// SecretMetadata.Labels alongside Secret.labels. Off by default:
	// see the package doc's "Labels trust boundary" note. A label and
	// an annotation with the same key collide; the label wins. Enabling
	// this also disables server-side LabelSelector pushdown, since an
	// annotation key cannot be expressed as a labels.k filter term.
	ConfigAnnotations = "annotations"
	// ConfigLabelAllowlist is an optional list of keys permitted to
	// propagate into SecretMetadata.Labels. Accepts []string or []any
	// of strings (the latter is what comes out of a JSON/YAML
	// unmarshal). Empty / nil / absent means every key is copied.
	ConfigLabelAllowlist = "labelAllowlist"
	// ConfigLabelFilter is an optional map[string]string of labels
	// every listed secret MUST carry to be returned from ListMetadata,
	// the analogue of the AWS connector's tagFilter. Applied in
	// addition to ProviderScope.LabelSelector (AND semantics). A
	// provider instance pinned to a tenant or environment sets this so
	// a misconfigured caller cannot enumerate past that boundary.
	ConfigLabelFilter = "labelFilter"
)

const (
	replicationAutomatic   = "automatic"
	replicationUserManaged = "user-managed"

	// latestAlias is the version alias an empty SecretRef.Version maps
	// to. Accepted by GetSecretVersion and AccessSecretVersion only.
	latestAlias = "latest"

	// maxSecretIDLength is the API's cap on a secret ID.
	maxSecretIDLength = 255

	// maxPayloadBytes is the API's cap on SecretPayload.data.
	maxPayloadBytes = 64 * 1024

	// listPageSize is the page size ListMetadata asks for. The API
	// caps page size at 25000.
	listPageSize = 1000
)

// ErrInvalidName is returned when a SecretRef.Name is not a valid
// Secret Manager secret ID, most often because it contains "/". The
// error says what the rule is but never echoes a value, so it is safe
// to log. It is deliberately distinct from providers.ErrNotFound: the
// request was refused, not looked up.
var ErrInvalidName = errors.New("gcpsecretmanager: invalid secret name")

// ErrInvalidScope is returned when the GCP project is missing or is not
// usable in a resource name.
var ErrInvalidScope = errors.New("gcpsecretmanager: invalid scope")

// ErrIfMatchUnsupported refuses a write that asked for optimistic
// concurrency. AddSecretVersion has no etag or precondition field, so
// the guarantee cannot be honoured (see the package doc).
var ErrIfMatchUnsupported = errors.New("gcpsecretmanager: PutOptions.IfMatch is not supported: AddSecretVersion has no precondition field")

// ErrValueTooLarge refuses a payload over the API's 64 KiB ceiling. It
// names the sizes only, never the value.
var ErrValueTooLarge = errors.New("gcpsecretmanager: value is larger than the 64 KiB payload limit")

// ErrChecksumMismatch is returned when the crc32c the service reports
// for a payload does not match the bytes received, which means the
// value was corrupted in transit. It names no value.
var ErrChecksumMismatch = errors.New("gcpsecretmanager: payload failed its crc32c check")

// castagnoli is the crc32c table Secret Manager uses for
// SecretPayload.data_crc32c.
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Register wires the GCP Secret Manager factory into r under Kind.
// Call this from main during startup; the package does NOT register
// itself via init() to keep global state out of test binaries.
func Register(r *providers.Registry) {
	r.Register(Kind, New)
}

// gcpSMClient is the small slice of the SDK client used by Provider.
// The signatures match the gapic client exactly, so
// *secretmanager.Client satisfies it directly and unit tests can
// inject a fake without reaching the network. ListSecrets is not here
// — see the package doc's note on the two test seams.
type gcpSMClient interface {
	GetSecret(ctx context.Context, req *secretmanagerpb.GetSecretRequest, opts ...gax.CallOption) (*secretmanagerpb.Secret, error)
	GetSecretVersion(ctx context.Context, req *secretmanagerpb.GetSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.SecretVersion, error)
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
	AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.SecretVersion, error)
	CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest, opts ...gax.CallOption) (*secretmanagerpb.Secret, error)
}

// listSecretsPage fetches one page of secrets and returns the token of
// the next page, empty when the listing is complete. The second test
// seam: the SDK's SecretIterator cannot be constructed by a test.
type listSecretsPage func(ctx context.Context, req *secretmanagerpb.ListSecretsRequest) (secrets []*secretmanagerpb.Secret, nextPageToken string, err error)

// pagerFor returns the production listSecretsPage, which drives the
// gapic iterator one page at a time.
func pagerFor(c *secretmanager.Client) listSecretsPage {
	return func(ctx context.Context, req *secretmanagerpb.ListSecretsRequest) ([]*secretmanagerpb.Secret, string, error) {
		it := c.ListSecrets(ctx, req)
		var page []*secretmanagerpb.Secret
		next, err := iterator.NewPager(it, int(req.GetPageSize()), req.GetPageToken()).NextPage(&page)
		if err != nil {
			return nil, "", err
		}
		return page, next, nil
	}
}

// settings is the parsed, validated form of a Config block. Parsing is
// separated from client construction so a bad config fails before any
// credential lookup or network call.
type settings struct {
	project          string
	location         string
	endpoint         string
	replication      string
	replicaLocations []string
	annotations      bool
	labelAllowlist   map[string]struct{}
	labelFilter      map[string]string
}

// Provider is a Google Cloud Secret Manager backend speaking the
// metadata/value-split providers.Provider interface.
type Provider struct {
	client   gcpSMClient
	listPage listSecretsPage
	set      settings

	// closer releases the SDK client built by New. nil when the client
	// was injected, as it is in tests.
	closer func() error
}

// New constructs a Provider backed by the real SDK client. The
// returned value satisfies providers.Provider.
func New(ctx context.Context, cfg providers.Config) (providers.Provider, error) {
	set, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}

	var opts []option.ClientOption
	if set.endpoint != "" {
		opts = append(opts, option.WithEndpoint(set.endpoint))
	}

	c, err := secretmanager.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("gcpsecretmanager: build client: %w", err)
	}
	return &Provider{client: c, listPage: pagerFor(c), set: set, closer: c.Close}, nil
}

// Close releases the SDK client's gRPC connection. providers.Provider
// does not declare it, so callers that build a Provider per request
// should either cache the Provider or type-assert for io.Closer; a
// Provider built with an injected client has nothing to close.
func (p *Provider) Close() error {
	if p.closer == nil {
		return nil
	}
	return p.closer()
}

// parseConfig validates a Config block and fills in defaults. Every
// error it returns happens before New builds a client, so a typo in
// chart values never reaches the network.
func parseConfig(cfg providers.Config) (settings, error) {
	set := settings{
		project:     stringFromCfg(cfg, ConfigProject),
		location:    stringFromCfg(cfg, ConfigLocation),
		endpoint:    stringFromCfg(cfg, ConfigEndpoint),
		replication: strings.ToLower(stringFromCfg(cfg, ConfigReplication)),
	}

	// An empty project is legal here: a SecretRef.Scope may supply it
	// per call. A malformed one is not.
	if set.project != "" {
		if err := validateProject(set.project); err != nil {
			return settings{}, err
		}
	}
	if set.location != "" {
		if err := validateLocation(set.location); err != nil {
			return settings{}, err
		}
		if set.endpoint == "" {
			set.endpoint = fmt.Sprintf("secretmanager.%s.rep.googleapis.com:443", set.location)
		}
	}

	if err := validateEndpoint(set.endpoint); err != nil {
		return settings{}, err
	}

	if set.replication == "" {
		set.replication = replicationAutomatic
	}
	switch set.replication {
	case replicationAutomatic:
	case replicationUserManaged:
		locs, err := readStringList(ConfigReplicaLocations, cfg[ConfigReplicaLocations])
		if err != nil {
			return settings{}, fmt.Errorf("gcpsecretmanager: %w", err)
		}
		if len(locs) == 0 {
			return settings{}, fmt.Errorf("gcpsecretmanager: config.%s=%q requires at least one entry in config.%s",
				ConfigReplication, replicationUserManaged, ConfigReplicaLocations)
		}
		for _, l := range locs {
			if err := validateLocation(l); err != nil {
				return settings{}, err
			}
		}
		set.replicaLocations = locs
	default:
		return settings{}, fmt.Errorf("gcpsecretmanager: config.%s must be %q or %q, got %q",
			ConfigReplication, replicationAutomatic, replicationUserManaged, set.replication)
	}

	annotations, err := readBool(ConfigAnnotations, cfg[ConfigAnnotations])
	if err != nil {
		return settings{}, fmt.Errorf("gcpsecretmanager: %w", err)
	}
	set.annotations = annotations

	allow, err := readStringList(ConfigLabelAllowlist, cfg[ConfigLabelAllowlist])
	if err != nil {
		return settings{}, fmt.Errorf("gcpsecretmanager: %w", err)
	}
	if len(allow) > 0 {
		set.labelAllowlist = make(map[string]struct{}, len(allow))
		for _, k := range allow {
			set.labelAllowlist[k] = struct{}{}
		}
	}

	filter, err := readStringMap(ConfigLabelFilter, cfg[ConfigLabelFilter])
	if err != nil {
		return settings{}, fmt.Errorf("gcpsecretmanager: %w", err)
	}
	set.labelFilter = filter

	return set, nil
}

// GetMetadata returns descriptive metadata without reading the value.
// Backed by GetSecret plus GetSecretVersion: the Secret resource has no
// current-version pointer, and neither response has a payload field.
//
// A secret that exists with no versions still returns its metadata,
// with an empty Version. A pinned SecretRef.Version that does not
// resolve is providers.ErrNotFound.
func (p *Provider) GetMetadata(ctx context.Context, ref providers.SecretRef) (providers.SecretMetadata, error) {
	name, err := p.secretName(ref.Scope, ref.Name)
	if err != nil {
		return providers.SecretMetadata{}, fmt.Errorf("gcpsecretmanager: get metadata %s: %w", ref, err)
	}

	sec, err := p.client.GetSecret(ctx, &secretmanagerpb.GetSecretRequest{Name: name})
	if err != nil {
		if isNotFound(err) {
			return providers.SecretMetadata{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
		}
		return providers.SecretMetadata{}, fmt.Errorf("gcpsecretmanager: get metadata %s: %w", ref, err)
	}

	md := providers.SecretMetadata{
		Ref:       ref,
		Labels:    p.exposedLabels(sec),
		CreatedAt: tsTime(sec.GetCreateTime()),
		// Checksum is intentionally empty: SecretVersion exposes
		// clientSpecifiedPayloadChecksum (a bool) but not the crc32c
		// value, so there is no content hash to report. The agent
		// populates this after GetValue.
	}

	ver, err := p.client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{
		Name: versionName(name, ref.Version),
	})
	switch {
	case err == nil:
		md.Version = providers.SecretVersion{
			ID:        lastSegment(ver.GetName()),
			CreatedAt: tsTime(ver.GetCreateTime()),
		}
		md.UpdatedAt = md.Version.CreatedAt
	case isNotFound(err) && ref.Version == "":
		// The secret exists but has no versions yet. Its metadata is
		// still valid; only the version is unknown.
	case isNotFound(err):
		return providers.SecretMetadata{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
	default:
		return providers.SecretMetadata{}, fmt.Errorf("gcpsecretmanager: get metadata version %s: %w", ref, err)
	}
	return md, nil
}

// ListMetadata enumerates secrets in the requested scope and returns
// one SecretMetadata per entry. Pagination is handled internally — the
// returned slice is fully materialized. No value is read.
//
// SecretMetadata.Version is left empty: ListSecrets returns no version
// pointer, and filling it would cost one GetSecretVersion per row.
//
// Results are filtered by the Provider's instance-level labelFilter
// (ConfigLabelFilter) and by the per-call scope.LabelSelector, with AND
// semantics. Both are pushed into the ListSecrets filter where that is
// exact and both are applied again here; see the package doc's
// "Discovery filtering" note.
func (p *Provider) ListMetadata(ctx context.Context, scope providers.ProviderScope) ([]providers.SecretMetadata, error) {
	project, err := p.projectFor(scope.Scope)
	if err != nil {
		return nil, fmt.Errorf("gcpsecretmanager: list secrets: %w", err)
	}
	parent := p.parentName(project)
	filter := p.serverFilter(scope.LabelSelector)

	var out []providers.SecretMetadata
	token := ""
	for {
		page, next, err := p.listPage(ctx, &secretmanagerpb.ListSecretsRequest{
			Parent:    parent,
			PageSize:  listPageSize,
			PageToken: token,
			Filter:    filter,
		})
		if err != nil {
			return nil, fmt.Errorf("gcpsecretmanager: list secrets in %s: %w", parent, err)
		}
		for _, s := range page {
			id := lastSegment(s.GetName())
			if id == "" {
				continue
			}
			// Match against the full sets, expose the allowlisted
			// subset (#39). The boundary is labels only; the caller's
			// selector may also see annotations (#40).
			if !matchesAll(boundaryLabels(s), p.set.labelFilter) {
				continue
			}
			if !matchesAll(p.selectableLabels(s), scope.LabelSelector) {
				continue
			}
			labels := p.exposedLabels(s)
			out = append(out, providers.SecretMetadata{
				Ref: providers.SecretRef{
					Provider: Kind,
					Scope:    project,
					Name:     id,
				},
				Labels:    labels,
				CreatedAt: tsTime(s.GetCreateTime()),
			})
		}
		if next == "" {
			break
		}
		token = next
	}
	return out, nil
}

// GetValue reads the secret payload with AccessSecretVersion, the only
// RPC in the API that returns secret data. The crc32c the service
// reports is verified before the bytes are returned. This is the only
// method on the Provider that touches the value; callers MUST NOT log
// the returned SecretValue.Bytes.
func (p *Provider) GetValue(ctx context.Context, ref providers.SecretRef) (providers.SecretValue, error) {
	name, err := p.secretName(ref.Scope, ref.Name)
	if err != nil {
		return providers.SecretValue{}, fmt.Errorf("gcpsecretmanager: get value %s: %w", ref, err)
	}

	out, err := p.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: versionName(name, ref.Version),
	})
	if err != nil {
		if isNotFound(err) {
			return providers.SecretValue{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
		}
		return providers.SecretValue{}, fmt.Errorf("gcpsecretmanager: get value %s: %w", ref, err)
	}

	// GetPayload() is nil-safe but the generated struct field is not: a
	// response with no payload made the old `out.GetPayload().DataCrc32C`
	// panic, which in the agent is an unrecovered panic on the job
	// goroutine and takes the process down rather than failing one job.
	payload := out.GetPayload()
	data := payload.GetData()
	if payload != nil && payload.DataCrc32C != nil {
		if got := int64(crc32.Checksum(data, castagnoli)); got != *payload.DataCrc32C {
			return providers.SecretValue{}, fmt.Errorf("gcpsecretmanager: get value %s: %w", ref, ErrChecksumMismatch)
		}
	}
	// SecretPayload carries one bytes field and no content type, so the
	// bytes are sniffed. Reporting "application/octet-stream" for text
	// would re-enter core#32 from the source side: it is the exact
	// discriminator awssecretsmanager.fieldFor reads, so a text value
	// copied to AWS would land in SecretBinary and stop being readable
	// by the AWS console and by anything reading SecretString.
	contentType := textContentType
	if !utf8.Valid(data) {
		contentType = binaryContentType
	}
	return providers.SecretValue{
		Bytes:       data,
		ContentType: contentType,
		// AccessSecretVersion echoes the version resource it served, so
		// even a ref that asked for "latest" resolves to a concrete
		// number here. PutValue still refuses IfMatch
		// (ErrIfMatchUnsupported); reporting the version costs nothing
		// and lets a caller detect a change it cannot prevent (agent#73).
		Version: providers.SecretVersion{ID: lastSegment(out.GetName())},
	}, nil
}

// PutValue writes a new secret version. Secret data is immutable in
// this API, so every write is a new version. If the secret does not
// exist yet, AddSecretVersion returns NotFound and PutValue creates the
// secret then retries — two calls, because CreateSecret does not accept
// a payload.
//
// Text and binary take the same path: SecretPayload has one bytes
// field and no discriminator, so a write can never move a value
// between fields the way core#32 described for AWS.
func (p *Provider) PutValue(ctx context.Context, ref providers.SecretRef, value providers.SecretValue, opts providers.PutOptions) (providers.SecretVersion, error) {
	if opts.IfMatch != "" {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: put %s: %w", ref, ErrIfMatchUnsupported)
	}
	if len(value.Bytes) > maxPayloadBytes {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: put %s: %w (%d bytes)", ref, ErrValueTooLarge, len(value.Bytes))
	}

	project, err := p.projectFor(ref.Scope)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: put %s: %w", ref, err)
	}
	if err := validateSecretID(ref.Name); err != nil {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: put %s: %w", ref, err)
	}

	crc := int64(crc32.Checksum(value.Bytes, castagnoli))
	add := &secretmanagerpb.AddSecretVersionRequest{
		Parent: p.secretNameIn(project, ref.Name),
		Payload: &secretmanagerpb.SecretPayload{
			Data:       value.Bytes,
			DataCrc32C: &crc,
		},
	}

	ver, err := p.client.AddSecretVersion(ctx, add)
	if err == nil {
		return versionFrom(ver), nil
	}
	if !isNotFound(err) {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: put %s: %w", ref, err)
	}

	if _, err := p.client.CreateSecret(ctx, &secretmanagerpb.CreateSecretRequest{
		Parent:   p.parentName(project),
		SecretId: ref.Name,
		Secret: &secretmanagerpb.Secret{
			Replication: p.replicationPolicy(),
			Labels:      copyLabels(opts.Labels),
		},
	}); err != nil {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: create %s: %w", ref, err)
	}

	ver, err = p.client.AddSecretVersion(ctx, add)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("gcpsecretmanager: put %s: %w", ref, err)
	}
	return versionFrom(ver), nil
}

// replicationPolicy returns the replication policy for a secret this
// connector creates. Regional secrets have none: the field is rejected
// on the regional service.
func (p *Provider) replicationPolicy() *secretmanagerpb.Replication {
	if p.set.location != "" {
		return nil
	}
	if p.set.replication == replicationUserManaged {
		replicas := make([]*secretmanagerpb.Replication_UserManaged_Replica, 0, len(p.set.replicaLocations))
		for _, l := range p.set.replicaLocations {
			replicas = append(replicas, &secretmanagerpb.Replication_UserManaged_Replica{Location: l})
		}
		return &secretmanagerpb.Replication{
			Replication: &secretmanagerpb.Replication_UserManaged_{
				UserManaged: &secretmanagerpb.Replication_UserManaged{Replicas: replicas},
			},
		}
	}
	return &secretmanagerpb.Replication{
		Replication: &secretmanagerpb.Replication_Automatic_{
			Automatic: &secretmanagerpb.Replication_Automatic{},
		},
	}
}

// projectFor resolves the project for a call: a non-empty scope wins
// over ConfigProject.
func (p *Provider) projectFor(scope string) (string, error) {
	project := scope
	if project == "" {
		project = p.set.project
	}
	if project == "" {
		return "", fmt.Errorf("%w: a project is required, from config.%s or the ref's scope", ErrInvalidScope, ConfigProject)
	}
	if err := validateProject(project); err != nil {
		return "", err
	}
	return project, nil
}

// parentName is the collection parent: projects/P, or
// projects/P/locations/L on the regional service.
func (p *Provider) parentName(project string) string {
	if p.set.location != "" {
		return "projects/" + project + "/locations/" + p.set.location
	}
	return "projects/" + project
}

// secretNameIn builds a secret resource name from an already-validated
// project and secret ID.
func (p *Provider) secretNameIn(project, id string) string {
	return p.parentName(project) + "/secrets/" + id
}

// secretName resolves and validates a scope and name into a secret
// resource name.
func (p *Provider) secretName(scope, name string) (string, error) {
	project, err := p.projectFor(scope)
	if err != nil {
		return "", err
	}
	if err := validateSecretID(name); err != nil {
		return "", err
	}
	return p.secretNameIn(project, name), nil
}

// versionName appends the version segment. An empty version maps to
// the "latest" alias; an operator-defined alias works the same way,
// since GetSecretVersion and AccessSecretVersion resolve both.
func versionName(secretName, version string) string {
	if version == "" {
		version = latestAlias
	}
	return secretName + "/versions/" + version
}

// labelsFrom maps a Secret's operator-supplied metadata onto
// SecretMetadata.Labels, subject to the allowlist and the annotations
// opt-in. See the package doc's "Labels trust boundary" note. Labels
// are applied after annotations, so a label wins a key collision. No
// secret DATA is ever copied here.
// Three different label sets, for three different jobs. Conflating them
// caused #39 and #40, so they are named rather than inlined.
//
// The allowlist is applied to NEITHER matching set. It controls what
// crosses into the catalog, and narrowing a view must never narrow what
// that view can find (#39).

// boundaryLabels is what ConfigLabelFilter matches against: the
// secret's labels as Google holds them, with no annotations folded in.
//
// ConfigLabelFilter is documented as a tenant boundary, "a provider
// instance pinned to a tenant or environment sets this so a
// misconfigured caller cannot enumerate past that boundary". Annotations
// are not labels, and letting one satisfy that boundary meant a secret
// with no labels at all could pass it (#40).
func boundaryLabels(sec *secretmanagerpb.Secret) map[string]string {
	return sec.GetLabels()
}

// selectableLabels is what a caller's ProviderScope.LabelSelector
// matches against: labels, plus annotations when ConfigAnnotations is
// on, because those are what the caller sees in the catalog.
//
// This is deliberately wider than boundaryLabels. The scope selector
// narrows a view inside a boundary the caller has already passed; it is
// not itself a boundary. Google's API cannot filter on annotations,
// which is why enabling them turns off the server-side filter pushdown
// and this match runs client-side instead.
func (p *Provider) selectableLabels(sec *secretmanagerpb.Secret) map[string]string {
	if !p.set.annotations {
		return sec.GetLabels()
	}
	out := map[string]string{}
	for k, v := range sec.GetAnnotations() {
		out[k] = v
	}
	for k, v := range sec.GetLabels() {
		out[k] = v
	}
	return out
}

// exposedLabels returns what crosses into SecretMetadata.Labels: the
// allowlisted keys, plus annotations when ConfigAnnotations is on.
// It runs AFTER both matches, never before.
func (p *Provider) exposedLabels(sec *secretmanagerpb.Secret) map[string]string {
	out := map[string]string{}
	if p.set.annotations {
		for k, v := range sec.GetAnnotations() {
			if p.labelAllowed(k) {
				out[k] = v
			}
		}
	}
	for k, v := range sec.GetLabels() {
		if p.labelAllowed(k) {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// labelAllowed reports whether a key may cross into the catalog. A nil
// allowlist permits every key; a non-nil one drops any key not listed,
// not just its value.
func (p *Provider) labelAllowed(key string) bool {
	if p.set.labelAllowlist == nil {
		return true
	}
	_, ok := p.set.labelAllowlist[key]
	return ok
}

// serverFilter builds the ListSecrets filter from the instance-level
// labelFilter and the per-call selector. It returns "" — no pushdown,
// relying on the post-list filter, which is authoritative — when
// annotations are enabled (an annotation key is not a labels.k term),
// when the two sets contradict each other, or when any key or value
// falls outside the characters that are safe to embed in the filter
// grammar.
func (p *Provider) serverFilter(selector map[string]string) string {
	if p.set.annotations {
		return ""
	}
	merged := make(map[string]string, len(p.set.labelFilter)+len(selector))
	for _, src := range []map[string]string{p.set.labelFilter, selector} {
		for k, v := range src {
			if existing, dup := merged[k]; dup && existing != v {
				return ""
			}
			merged[k] = v
		}
	}
	if len(merged) == 0 {
		return ""
	}

	keys := make([]string, 0, len(merged))
	for k := range merged {
		if !safeFilterKey(k) || !safeFilterValue(merged[k]) {
			return ""
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString(" AND ")
		}
		fmt.Fprintf(&b, "labels.%s=%q", k, merged[k])
	}
	return b.String()
}

// matchesAll returns true when every key/value in want is present in
// got with the same value. A nil/empty want matches anything.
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

// validateSecretID enforces the API's secret ID rules before any
// request is made. It never echoes the input.
func validateSecretID(name string) error {
	if name == "" {
		return fmt.Errorf("%w: the name is empty", ErrInvalidName)
	}
	if len(name) > maxSecretIDLength {
		return fmt.Errorf("%w: longer than %d characters", ErrInvalidName, maxSecretIDLength)
	}
	for i := 0; i < len(name); i++ {
		if !isSecretIDByte(name[i]) {
			return fmt.Errorf("%w: a secret ID may contain only letters, digits, '-' and '_'. Secret Manager has no path separator, so a name containing '/' has to be mapped by the caller", ErrInvalidName)
		}
	}
	return nil
}

func isSecretIDByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '-', c == '_':
		return true
	}
	return false
}

// validateProject refuses a project that could not appear in a
// resource name. Project IDs, project numbers and domain-scoped IDs
// ("example.com:project-id") are all accepted.
func validateProject(project string) error {
	for i := 0; i < len(project); i++ {
		c := project[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':':
		default:
			return fmt.Errorf("%w: a project may contain only letters, digits, '-', '_', '.' and ':'", ErrInvalidScope)
		}
	}
	return nil
}

// validateLocation refuses a location that could not appear in a
// resource name or an endpoint.
// validateEndpoint checks ConfigEndpoint before it reaches
// option.WithEndpoint.
//
// Application Default Credentials mint a cloud-platform-scoped OAuth2
// bearer token, and the transport attaches it to every call whatever
// the host. An endpoint nobody checked is therefore a way to send that
// token somewhere it can be captured and replayed against the real API
// (#41). The agent refuses this key in a job payload for the same
// reason, but an operator can still set it, and a typo should not be
// able to send credentials to a host they did not mean.
//
// Accepts the bare host:port form the regional endpoints use
// (secretmanager.europe-west1.rep.googleapis.com:443) and an explicit
// https:// URL. Everything else is refused.
func validateEndpoint(endpoint string) error {
	e := strings.TrimSpace(endpoint)
	if e == "" {
		return nil
	}
	if strings.Contains(e, "@") {
		return fmt.Errorf("gcpsecretmanager: config.%s must not carry credentials", ConfigEndpoint)
	}
	rest := e
	switch {
	case strings.HasPrefix(e, "https://"):
		rest = strings.TrimPrefix(e, "https://")
	case strings.Contains(e, "://"):
		scheme, _, _ := strings.Cut(e, "://")
		return fmt.Errorf("gcpsecretmanager: config.%s must be https or a bare host:port, got scheme %q; a plaintext or non-HTTP endpoint would expose the credential the transport attaches",
			ConfigEndpoint, scheme)
	}
	// A path would silently be dropped by the SDK, so a value carrying
	// one does not mean what whoever wrote it thinks.
	if i := strings.IndexAny(rest, "/?#"); i != -1 {
		if strings.TrimRight(rest[i:], "/") != "" {
			return fmt.Errorf("gcpsecretmanager: config.%s must be a host, optionally with a port, and no path", ConfigEndpoint)
		}
		rest = rest[:i]
	}
	host := rest
	if h, port, ok := strings.Cut(rest, ":"); ok {
		host = h
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("gcpsecretmanager: config.%s has an invalid port %q", ConfigEndpoint, port)
		}
	}
	if host == "" {
		return fmt.Errorf("gcpsecretmanager: config.%s has no host", ConfigEndpoint)
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
		default:
			return fmt.Errorf("gcpsecretmanager: config.%s host %q contains an invalid character %q", ConfigEndpoint, host, r)
		}
	}
	return nil
}

func validateLocation(location string) error {
	if location == "" {
		return fmt.Errorf("%w: the location is empty", ErrInvalidScope)
	}
	for i := 0; i < len(location); i++ {
		c := location[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		default:
			return fmt.Errorf("%w: a location may contain only lowercase letters, digits and '-'", ErrInvalidScope)
		}
	}
	return nil
}

// safeFilterKey reports whether a label key can be embedded in a
// ListSecrets filter as a labels.<key> field path.
func safeFilterKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		if !isSecretIDByte(k[i]) {
			return false
		}
	}
	return true
}

// safeFilterValue reports whether a label value can be embedded in a
// quoted ListSecrets filter term without any escaping.
func safeFilterValue(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !isSecretIDByte(c) && c != '.' {
			return false
		}
	}
	return true
}

// isNotFound maps a provider error onto the NotFound status. The gapic
// error satisfies GRPCStatus() through gax's apierror, so
// status.FromError reads it directly; apierror.FromError is the
// transport-agnostic form, which matters if the client is ever switched
// to NewRESTClient, since APIError maps HTTP codes onto gRPC codes.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	if st, ok := status.FromError(err); ok && st.Code() == codes.NotFound {
		return true
	}
	if ae, ok := apierror.FromError(err); ok {
		if st := ae.GRPCStatus(); st != nil && st.Code() == codes.NotFound {
			return true
		}
	}
	return false
}

// versionFrom maps an AddSecretVersion response onto SecretVersion.
func versionFrom(ver *secretmanagerpb.SecretVersion) providers.SecretVersion {
	out := providers.SecretVersion{ID: lastSegment(ver.GetName()), CreatedAt: tsTime(ver.GetCreateTime())}
	if out.CreatedAt.IsZero() {
		out.CreatedAt = time.Now().UTC()
	}
	return out
}

// lastSegment returns the final "/"-separated segment of a resource
// name: the secret ID of a secret, or the version ID of a version.
func lastSegment(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

func tsTime(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}

func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func stringFromCfg(cfg providers.Config, key string) string {
	s, _ := cfg[key].(string)
	return s
}

// readBool accepts a bool or the strings "true"/"false". Anything else
// fails loudly so a typo in chart values doesn't silently leave an
// opt-in off.
func readBool(key string, raw any) (bool, error) {
	switch v := raw.(type) {
	case nil:
		return false, nil
	case bool:
		return v, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			return true, nil
		case "false", "":
			return false, nil
		}
		return false, fmt.Errorf("config.%s must be a bool, got %q", key, v)
	default:
		return false, fmt.Errorf("config.%s must be a bool, got %T", key, raw)
	}
}

// readStringList accepts []string or []any of strings (the latter is
// what comes out of a JSON/YAML unmarshal).
func readStringList(key string, raw any) ([]string, error) {
	switch v := raw.(type) {
	case nil:
		return nil, nil
	case []string:
		if len(v) == 0 {
			return nil, nil
		}
		return append([]string(nil), v...), nil
	case []any:
		if len(v) == 0 {
			return nil, nil
		}
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("config.%s must be a list of strings, got element of type %T", key, e)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("config.%s must be []string, got %T", key, raw)
	}
}

// readStringMap accepts map[string]string or map[string]any of strings.
func readStringMap(key string, raw any) (map[string]string, error) {
	switch m := raw.(type) {
	case nil:
		return nil, nil
	case map[string]string:
		if len(m) == 0 {
			return nil, nil
		}
		out := make(map[string]string, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out, nil
	case map[string]any:
		if len(m) == 0 {
			return nil, nil
		}
		out := make(map[string]string, len(m))
		for k, v := range m {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("config.%s[%q] must be a string, got %T", key, k, v)
			}
			out[k] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("config.%s must be map[string]string, got %T", key, raw)
	}
}
