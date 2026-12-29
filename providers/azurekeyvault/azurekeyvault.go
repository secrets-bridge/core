// Package azurekeyvault implements providers.Provider against the Azure
// Key Vault secrets plane using azure-sdk-for-go's azsecrets. Keys and
// certificates are out of scope: this connector only reads and writes
// secrets.
//
// Auth (all of it stays in this package):
//   - workload-identity (default): azidentity.NewWorkloadIdentityCredential.
//     On AKS the workload-identity webhook injects AZURE_CLIENT_ID,
//     AZURE_TENANT_ID and AZURE_FEDERATED_TOKEN_FILE, which the credential
//     reads itself; the token file is re-read on every exchange, so the
//     path must never be hard-coded. Config may override each value.
//   - managed-identity: azidentity.NewManagedIdentityCredential, for
//     non-AKS hosts and the AKS kubelet identity. clientID selects a
//     user-assigned identity.
//   - environment: azidentity.NewEnvironmentCredential (AZURE_CLIENT_ID,
//     AZURE_TENANT_ID and AZURE_CLIENT_SECRET or a client certificate).
//     Dev and CI only, the same posture as the Vault connector's token mode.
//   - default: azidentity.NewDefaultAzureCredential. Convenient, but it
//     falls through to a developer CLI login when the webhook env is
//     missing, so workload-identity is the default here: a missing webhook
//     then fails loudly instead of silently authenticating as a human.
//
// Credential material is never accepted through Config. A client secret,
// certificate password or bearer token in the config block is refused with
// ErrCredentialInConfig before any request is made, so a control plane that
// starts putting credentials in a job payload fails at the connector
// instead of shipping them to the provider.
//
// Metadata vs. value split. Key Vault enforces it in the type system and
// in the permission model, which makes this connector's split stronger
// than the AWS one:
//   - GetMetadata drains NewListSecretPropertiesVersionsPager — there is no
//     single-secret metadata GET in the secrets plane, so one metadata read
//     costs one list of every version of that secret. Each item is a
//     *azsecrets.SecretProperties, a type with no Value field at all.
//     ref.Version selects the matching version; an empty ref.Version
//     selects max(Attributes.Created), since nothing in the response marks
//     which version is current. GetSecret is never called from this path.
//   - ListMetadata drains NewListSecretPropertiesPager, the same value-free
//     element type, and returns a fully materialized slice.
//   - Both metadata calls need only the secrets/list permission; GetSecret
//     needs secrets/get. A list-only control-plane principal cannot reach
//     a value even by programming error.
//   - GetValue calls GetSecret — agent only.
//   - PutValue calls SetSecret, which covers create and update in one call:
//     an existing name gets a new version. The response echoes the value
//     back; PutValue deliberately never reads it and returns only the
//     version.
//
// Name shape is the sharpest constraint here. A Key Vault secret name may
// only contain 0-9, a-z, A-Z and "-", up to 127 characters, so the
// hierarchical refs the AWS and Vault connectors take for granted
// ("team-alpha/uat/db", "billing/prod/db") are not valid names. This
// connector refuses them with ErrInvalidName rather than inventing a
// flattening: a reversible name mapping affects the api's secret_ref
// column and the agent payload, so it is a cross-repo decision and not
// something to settle inside core.
//
// Scope has no native meaning in Key Vault. One client is pinned to one
// vault URL and Get Secrets enumerates the whole vault with no server-side
// prefix or tag filter, so:
//   - the vault URL is the scope boundary and lives in Config (Azure RBAC
//     can be scoped per vault and per secret);
//   - ProviderScope.Scope is applied as a client-side name prefix and is
//     never joined into a secret name;
//   - ProviderScope.LabelSelector and ConfigTagFilter are both matched
//     in-process with AND semantics, like awssecretsmanager.
//
// Tags / Labels trust boundary. SecretProperties.Tags is returned by both
// pagers and maps straight onto SecretMetadata.Labels. Key Vault's own docs
// state that a caller holding list or get permission can read tags, so tags
// cross into the catalog on a list-only principal: the caveat on
// providers.SecretMetadata.Labels applies here verbatim. Set
// ConfigLabelAllowlist to restrict which tag keys may cross. Filtering
// (ConfigTagFilter, scope.LabelSelector) is applied to the full tag set
// before the allowlist narrows what is exposed, so narrowing the catalog
// view never silently widens the result set.
//
// Values are text. Set Secret's body has exactly one required member,
// "value", of type string; there is no binary counterpart anywhere in the
// secrets plane, and contentType is a free-text hint that does not change
// storage. So the AWS defect where a text payload landed in SecretBinary
// has no analogue here. The inverse risk does apply: because "value" is a
// JSON string, non-UTF-8 bytes cannot be stored verbatim, and silently
// base64-encoding them would hand every other reader of that vault base64
// text instead of the bytes. PutValue therefore refuses a non-UTF-8 value
// by default. Set ConfigAllowBinary to base64-wrap it instead; the wrap is
// declared in contentType as "application/octet-stream;base64" so another
// reader can tell, and GetValue decodes a value carrying that marker back
// to the original bytes.
//
// Other limits and caveats:
//   - SecretMetadata.Checksum is always empty: no Key Vault response
//     carries a content hash, and the control plane must not read a value
//     to compute one. The agent fills it in after GetValue.
//   - ListMetadata leaves SecretVersion empty. Get Secrets returns base
//     identifiers with no version segment, so populating it would cost an
//     N+1 versions call per secret.
//   - providers.PutOptions.IfMatch cannot be honoured: Set Secret has no
//     ETag / If-Match, and emulating it with read-compare-write would be
//     racy and would force a value read. PutValue refuses an IfMatch with
//     ErrIfMatchUnsupported rather than faking it.
//   - A value is capped at 25 KB by the service and by maxValueBytes here,
//     and the cap is checked against the bytes actually sent (after any
//     base64 wrap), so operators get a connector error instead of a 400.
//   - Secrets with Managed == true back a Key Vault certificate and are not
//     operator-managed secrets. ListMetadata skips them unless
//     ConfigIncludeManaged is set.
//   - maxresults on both list operations is capped at 25 by the service and
//     the SDK does not expose it, so a large vault means many round trips.
//     Per-vault throttling is a real limit; azcore's default retry policy
//     honours Retry-After on 429 and this connector leaves it enabled.
//   - Soft delete: a deleted-but-not-purged name 404s on read and is
//     reported in the field to reject SetSecret with 409 Conflict instead
//     of creating a new version. The 404 maps to providers.ErrNotFound; the
//     409 is surfaced as the service returned it. Neither is stated in the
//     REST reference, so both want a live check before anyone relies on them.
//   - GetSecretOptions.OutContentType (certificate format conversion) is
//     deliberately left nil, and ClientOptions.DisableChallengeResourceVerification
//     is left false; a non-public cloud is served by pointing vaultURL at
//     that cloud's DNS suffix.
package azurekeyvault

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/secrets-bridge/core/providers"
)

// Kind is the canonical provider name used during Registry lookups.
const Kind = "azure-kv"

// Config keys recognised by New.
const (
	// ConfigVaultURL is the vault's data-plane URL, for example
	// "https://example-vault.vault.azure.net/". Required. One client is
	// pinned to one vault, which is also the scope boundary.
	ConfigVaultURL = "vaultURL"
	// ConfigAuthMethod selects the credential: "workload-identity"
	// (default), "managed-identity", "environment" or "default".
	ConfigAuthMethod = "authMethod"
	// ConfigClientID overrides AZURE_CLIENT_ID for workload identity, or
	// selects a user-assigned managed identity.
	ConfigClientID = "clientID"
	// ConfigTenantID overrides AZURE_TENANT_ID for workload identity.
	ConfigTenantID = "tenantID"
	// ConfigTokenFilePath overrides AZURE_FEDERATED_TOKEN_FILE. Leave it
	// unset on AKS: the webhook sets the variable and the path is an
	// implementation detail that has changed before.
	ConfigTokenFilePath = "tokenFilePath"
	// ConfigTagFilter is an optional map[string]string of tags every
	// listed secret MUST carry to be returned from ListMetadata. Applied
	// in addition to ProviderScope.LabelSelector (AND semantics) and
	// matched against the full tag set, before ConfigLabelAllowlist
	// narrows what is exposed.
	ConfigTagFilter = "tagFilter"
	// ConfigLabelAllowlist is an optional list of tag keys permitted to
	// propagate into SecretMetadata.Labels. Accepts []string or []any of
	// strings. Empty / nil / absent means every tag key is copied. See
	// the package doc's tags/Labels trust boundary note.
	ConfigLabelAllowlist = "labelAllowlist"
	// ConfigIncludeManaged includes certificate-backed secrets
	// (Managed == true) in ListMetadata. Off by default: those are
	// managed by Key Vault, not by an operator.
	ConfigIncludeManaged = "includeManaged"
	// ConfigAllowBinary lets PutValue base64-wrap a non-UTF-8 value
	// instead of refusing it, declaring the wrap in contentType. Off by
	// default, because every other reader of the vault then sees base64
	// text rather than the bytes.
	ConfigAllowBinary = "allowBinary"
)

// Auth method names accepted by ConfigAuthMethod.
const (
	authMethodWorkloadIdentity = "workload-identity"
	authMethodManagedIdentity  = "managed-identity"
	authMethodEnvironment      = "environment"
	authMethodDefault          = "default"
)

const (
	// maxNameLen is the Key Vault limit on a secret name.
	maxNameLen = 127
	// maxValueBytes is the Key Vault limit on a secret value.
	maxValueBytes = 25 * 1024
	// binaryContentType marks a value this connector base64-wrapped, so
	// another reader can tell it is not the plain payload.
	binaryContentType = "application/octet-stream;base64"
	// binaryInnerContentType is what GetValue reports after unwrapping.
	binaryInnerContentType = "application/octet-stream"
	// textContentType is reported when the stored secret declares none.
	textContentType = "text/plain"
	// errorCodeSecretNotFound is the service error code on a missing
	// secret. It is a secondary signal only: azcore populates ErrorCode
	// from the x-ms-error-code header or the body's error.code and
	// documents it as present only "if available", so it can be empty.
	errorCodeSecretNotFound = "SecretNotFound"
	// idSecretsSegment is the object-identifier path segment that marks a
	// secret: {vault}/secrets/{name}[/{version}].
	idSecretsSegment = "secrets"
)

// ErrInvalidName is returned when a secret name cannot exist in Key
// Vault: empty, longer than 127 characters, or carrying a character
// outside 0-9, a-z, A-Z and "-" (a "/" in a hierarchical ref is the
// common case). The error says which rule was broken and names the ref;
// it never carries a value. It is deliberately distinct from
// providers.ErrNotFound: the request was refused, not looked up.
var ErrInvalidName = errors.New("azurekeyvault: invalid secret name")

// ErrIfMatchUnsupported is returned when PutOptions.IfMatch is set. Set
// Secret has no If-Match, and this connector does not emulate one.
var ErrIfMatchUnsupported = errors.New("azurekeyvault: Set Secret has no If-Match, so PutOptions.IfMatch cannot be honoured")

// ErrValueTooLarge is returned when a value exceeds Key Vault's 25 KB
// limit. The error carries the byte length, never the value.
var ErrValueTooLarge = errors.New("azurekeyvault: value exceeds the Key Vault size limit")

// ErrCredentialInConfig is returned by New when the config block carries
// credential material. Credentials reach this connector through the
// environment the workload-identity webhook sets up, never through a
// config block that may have travelled from the control plane.
var ErrCredentialInConfig = errors.New("azurekeyvault: credential material is not accepted in config")

// errNotText refuses a write of non-UTF-8 bytes, which Key Vault's
// string-typed value member cannot hold verbatim. It names no value.
var errNotText = errors.New("the value is not valid UTF-8 text and Key Vault stores secret values as strings; set config." + ConfigAllowBinary + " to base64-wrap it instead")

// refusedConfigKeys are config keys that would carry credential
// material. Refusing the likely names now closes the door before a
// future caller opens it, the same way the agent's resolvers refuse a
// Vault token and the seven AWS credential key names.
var refusedConfigKeys = []string{
	"clientSecret",
	"client_secret",
	"clientCertificate",
	"clientCertificatePath",
	"clientCertificatePassword",
	"certificatePassword",
	"accessToken",
	"token",
	"password",
	"credentials",
}

// Register wires the Azure Key Vault factory into r under Kind. Call
// this from main during startup; the package does NOT register itself
// via init() to keep global state out of test binaries.
func Register(r *providers.Registry) {
	r.Register(Kind, New)
}

// keyVaultClient is the small slice of azsecrets.Client that Provider
// actually calls. Defining it as an interface lets unit tests inject a
// fake; the real *azsecrets.Client satisfies the same shape. The list
// calls return azcore's concrete generic pager, so a fake builds its
// pages with runtime.NewPager (see the test file).
type keyVaultClient interface {
	GetSecret(ctx context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
	SetSecret(ctx context.Context, name string, parameters azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error)
	NewListSecretPropertiesPager(options *azsecrets.ListSecretPropertiesOptions) *runtime.Pager[azsecrets.ListSecretPropertiesResponse]
	NewListSecretPropertiesVersionsPager(name string, options *azsecrets.ListSecretPropertiesVersionsOptions) *runtime.Pager[azsecrets.ListSecretPropertiesVersionsResponse]
}

// Provider is an Azure Key Vault secrets backend speaking the
// metadata/value-split providers.Provider interface.
type Provider struct {
	client keyVaultClient

	tagFilter      map[string]string
	labelAllowlist map[string]struct{}
	includeManaged bool
	allowBinary    bool
}

// New constructs a Provider backed by the real azsecrets client. The
// returned value satisfies providers.Provider.
func New(_ context.Context, cfg providers.Config) (providers.Provider, error) {
	if err := refuseCredentialKeys(cfg); err != nil {
		return nil, err
	}

	vaultURL := stringFromCfg(cfg, ConfigVaultURL)
	if vaultURL == "" {
		return nil, fmt.Errorf("azurekeyvault: config.%s is required", ConfigVaultURL)
	}
	if err := validateVaultURL(vaultURL); err != nil {
		return nil, err
	}

	tagFilter, err := readTagFilter(cfg[ConfigTagFilter])
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: %w", err)
	}
	labelAllowlist, err := readLabelAllowlist(cfg[ConfigLabelAllowlist])
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: %w", err)
	}
	includeManaged, err := readBool(cfg[ConfigIncludeManaged], ConfigIncludeManaged)
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: %w", err)
	}
	allowBinary, err := readBool(cfg[ConfigAllowBinary], ConfigAllowBinary)
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: %w", err)
	}

	cred, err := credentialFor(cfg)
	if err != nil {
		return nil, err
	}
	client, err := azsecrets.NewClient(vaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: build client: %w", err)
	}

	return &Provider{
		client:         client,
		tagFilter:      tagFilter,
		labelAllowlist: labelAllowlist,
		includeManaged: includeManaged,
		allowBinary:    allowBinary,
	}, nil
}

// credentialFor builds the token credential named by
// ConfigAuthMethod. Every credential reads its own secrets from the
// process environment; none of them accept material from cfg.
func credentialFor(cfg providers.Config) (azcore.TokenCredential, error) {
	method := stringFromCfg(cfg, ConfigAuthMethod)
	if method == "" {
		method = authMethodWorkloadIdentity
	}
	switch method {
	case authMethodWorkloadIdentity:
		opts := &azidentity.WorkloadIdentityCredentialOptions{
			ClientID:      stringFromCfg(cfg, ConfigClientID),
			TenantID:      stringFromCfg(cfg, ConfigTenantID),
			TokenFilePath: stringFromCfg(cfg, ConfigTokenFilePath),
		}
		cred, err := azidentity.NewWorkloadIdentityCredential(opts)
		if err != nil {
			return nil, fmt.Errorf("azurekeyvault: workload identity credential: %w", err)
		}
		return cred, nil

	case authMethodManagedIdentity:
		opts := &azidentity.ManagedIdentityCredentialOptions{}
		if id := stringFromCfg(cfg, ConfigClientID); id != "" {
			opts.ID = azidentity.ClientID(id)
		}
		cred, err := azidentity.NewManagedIdentityCredential(opts)
		if err != nil {
			return nil, fmt.Errorf("azurekeyvault: managed identity credential: %w", err)
		}
		return cred, nil

	case authMethodEnvironment:
		cred, err := azidentity.NewEnvironmentCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("azurekeyvault: environment credential: %w", err)
		}
		return cred, nil

	case authMethodDefault:
		cred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("azurekeyvault: default credential: %w", err)
		}
		return cred, nil

	default:
		return nil, fmt.Errorf("azurekeyvault: unsupported %s %q", ConfigAuthMethod, method)
	}
}

// GetMetadata returns metadata for one secret without reading its value.
//
// The Key Vault secrets plane has no single-secret metadata GET, so this
// drains Get Secret Versions, whose documented contract is "No values are
// returned for the secrets" and whose Go element type (SecretProperties)
// has no Value field. ref.Version picks that version; an empty
// ref.Version picks the newest by Attributes.Created, because nothing in
// the response marks which version is current.
func (p *Provider) GetMetadata(ctx context.Context, ref providers.SecretRef) (providers.SecretMetadata, error) {
	if err := validateName(ref.Name); err != nil {
		return providers.SecretMetadata{}, fmt.Errorf("azurekeyvault: get metadata %s: %w", ref, err)
	}

	var (
		selected *azsecrets.SecretProperties
		created  time.Time
	)
	pager := p.client.NewListSecretPropertiesVersionsPager(ref.Name, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isNotFound(err) {
				return providers.SecretMetadata{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
			}
			return providers.SecretMetadata{}, fmt.Errorf("azurekeyvault: list versions %s: %w", ref, err)
		}
		for _, props := range page.Value {
			if props == nil {
				continue
			}
			name, version, ok := parseSecretID(props.ID)
			if !ok || name == "" {
				continue
			}
			if ref.Version != "" {
				if version == ref.Version {
					selected = props
				}
				continue
			}
			if at := attrCreated(props.Attributes); selected == nil || at.After(created) {
				selected, created = props, at
			}
		}
	}
	if selected == nil {
		// A name that was never created 404s, which the loop above maps
		// to ErrNotFound. An empty page, or a pinned version that no
		// longer exists, lands here and means the same thing.
		return providers.SecretMetadata{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
	}
	return p.metadataFrom(ref, selected), nil
}

// ListMetadata enumerates the vault and returns one SecretMetadata per
// secret. Pagination is handled internally — the returned slice is fully
// materialized.
//
// Get Secrets enumerates the entire vault with no server-side prefix or
// tag filter, so results are narrowed in-process by:
//   - scope.Scope, as a secret-name prefix (Key Vault has no namespaces;
//     the vault URL is the real boundary);
//   - the instance-level tagFilter (Config["tagFilter"]);
//   - the per-call scope.LabelSelector.
//
// AND semantics: a row must match all three to be returned. Values are
// never read: the element type carries no value and the call needs only
// the secrets/list permission.
func (p *Provider) ListMetadata(ctx context.Context, scope providers.ProviderScope) ([]providers.SecretMetadata, error) {
	var out []providers.SecretMetadata
	pager := p.client.NewListSecretPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("azurekeyvault: list secrets: %w", err)
		}
		for _, props := range page.Value {
			if props == nil {
				continue
			}
			name, _, ok := parseSecretID(props.ID)
			if !ok || name == "" {
				continue
			}
			if !p.includeManaged && props.Managed != nil && *props.Managed {
				continue
			}
			if scope.Scope != "" && !strings.HasPrefix(name, scope.Scope) {
				continue
			}
			// Filter on the full tag set, then expose only the
			// allowlisted keys: narrowing the catalog view must not
			// widen the result set.
			tags := tagsToLabels(props.Tags)
			if !matchesAll(tags, p.tagFilter) {
				continue
			}
			if !matchesAll(tags, scope.LabelSelector) {
				continue
			}
			out = append(out, providers.SecretMetadata{
				Ref: providers.SecretRef{
					Provider: Kind,
					Scope:    scope.Scope,
					Name:     name,
				},
				Labels:      p.allowlisted(tags),
				ContentType: derefString(props.ContentType),
				CreatedAt:   attrCreated(props.Attributes),
				UpdatedAt:   attrUpdated(props.Attributes),
				// Version stays empty: Get Secrets returns base
				// identifiers with no version segment, and resolving
				// one would cost a versions call per secret.
				// Checksum stays empty: no Key Vault response carries
				// a content hash; the agent computes it after GetValue.
			})
		}
	}
	return out, nil
}

// GetValue reads the secret payload. This is the only method on the
// Provider that touches the value; callers MUST NOT log the returned
// SecretValue.Bytes. An empty ref.Version reads the latest version.
func (p *Provider) GetValue(ctx context.Context, ref providers.SecretRef) (providers.SecretValue, error) {
	if err := validateName(ref.Name); err != nil {
		return providers.SecretValue{}, fmt.Errorf("azurekeyvault: get %s: %w", ref, err)
	}
	resp, err := p.client.GetSecret(ctx, ref.Name, ref.Version, nil)
	if err != nil {
		if isNotFound(err) {
			return providers.SecretValue{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
		}
		return providers.SecretValue{}, fmt.Errorf("azurekeyvault: get %s: %w", ref, err)
	}
	if resp.Value == nil {
		return providers.SecretValue{}, fmt.Errorf("%w: %s", providers.ErrNotFound, ref)
	}

	ct := derefString(resp.ContentType)
	if isBase64ContentType(ct) {
		raw, err := base64.StdEncoding.DecodeString(*resp.Value)
		if err != nil {
			// The decode error itself would quote the offending input,
			// so it is dropped: the message names the ref, the
			// operation and the marker only.
			return providers.SecretValue{}, fmt.Errorf(
				"azurekeyvault: get %s: value is marked %q but is not valid base64", ref, binaryContentType)
		}
		return providers.SecretValue{
			Bytes: raw, ContentType: binaryInnerContentType, Version: valueVersion(resp),
		}, nil
	}
	if ct == "" {
		ct = textContentType
	}
	return providers.SecretValue{
		Bytes: []byte(*resp.Value), ContentType: ct, Version: valueVersion(resp),
	}, nil
}

// PutValue writes a new version. One SetSecret covers create and update:
// "If the named secret already exists, Azure Key Vault creates a new
// version of that secret", so there is no create fallback like the AWS
// connector needs.
//
// A non-UTF-8 value is refused unless ConfigAllowBinary is set, in which
// case it is base64-wrapped and the wrap is declared in contentType. The
// SetSecret response echoes the value back; it is deliberately never read.
func (p *Provider) PutValue(ctx context.Context, ref providers.SecretRef, value providers.SecretValue, opts providers.PutOptions) (providers.SecretVersion, error) {
	if err := validateName(ref.Name); err != nil {
		return providers.SecretVersion{}, fmt.Errorf("azurekeyvault: put %s: %w", ref, err)
	}
	if opts.IfMatch != "" {
		return providers.SecretVersion{}, fmt.Errorf("azurekeyvault: put %s: %w", ref, ErrIfMatchUnsupported)
	}

	payload, contentType, err := p.encode(value, opts)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("azurekeyvault: put %s: %w", ref, err)
	}
	if len(payload) > maxValueBytes {
		return providers.SecretVersion{}, fmt.Errorf("azurekeyvault: put %s: %w: %d bytes, limit %d",
			ref, ErrValueTooLarge, len(payload), maxValueBytes)
	}

	tags := labelsToTags(opts.Labels)
	if opts.Labels == nil {
		// Key Vault stores tags per VERSION, and SetSecret creates a
		// version. azsecrets omits a nil Tags from the request body, and
		// an omitted Tags does not inherit: the new version comes back
		// with none. PutOptions says "nil leaves labels unchanged", so
		// the only way to honour that is to read the current version's
		// tags and send them again (#42).
		//
		// That costs one metadata call per write. awssecretsmanager
		// needs no equivalent because PutSecretValue has no Tags field
		// at all, so a write there cannot drop them.
		carried, err := p.currentTags(ctx, ref.Name)
		if err != nil {
			return providers.SecretVersion{}, fmt.Errorf("azurekeyvault: put %s: carry tags forward: %w", ref, err)
		}
		tags = carried
	}

	params := azsecrets.SetSecretParameters{
		Value: &payload,
		Tags:  tags,
	}
	if contentType != "" {
		params.ContentType = &contentType
	}
	resp, err := p.client.SetSecret(ctx, ref.Name, params, nil)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("azurekeyvault: put %s: %w", ref, err)
	}
	return versionFromSet(resp), nil
}

// encode turns a SecretValue into the string Key Vault stores, plus the
// contentType to declare. Valid UTF-8 goes through verbatim with the
// caller's content type (value.ContentType wins over opts.ContentType).
// Anything else is refused unless allowBinary is set, in which case it is
// base64-wrapped and marked.
func (p *Provider) encode(value providers.SecretValue, opts providers.PutOptions) (payload string, contentType string, err error) {
	ct := value.ContentType
	if ct == "" {
		ct = opts.ContentType
	}
	if utf8.Valid(value.Bytes) {
		return string(value.Bytes), ct, nil
	}
	if !p.allowBinary {
		return "", "", errNotText
	}
	return base64.StdEncoding.EncodeToString(value.Bytes), binaryContentType, nil
}

// metadataFrom maps one SecretProperties onto SecretMetadata. Tags are
// copied into Labels subject to p.labelAllowlist — see the package doc's
// tags/Labels trust boundary note.
func (p *Provider) metadataFrom(ref providers.SecretRef, props *azsecrets.SecretProperties) providers.SecretMetadata {
	_, version, _ := parseSecretID(props.ID)
	created := attrCreated(props.Attributes)
	return providers.SecretMetadata{
		Ref: ref,
		Version: providers.SecretVersion{
			ID:        version,
			CreatedAt: created,
		},
		Labels:      p.allowlisted(tagsToLabels(props.Tags)),
		ContentType: derefString(props.ContentType),
		CreatedAt:   created,
		UpdatedAt:   attrUpdated(props.Attributes),
		// Checksum is intentionally empty: no Key Vault metadata
		// response exposes a content hash, and the control plane must
		// not read a value to compute one. The agent fills this in
		// after GetValue.
	}
}

// allowlisted drops every key not permitted into Labels. A nil
// labelAllowlist copies everything (the default); a non-nil one drops a
// disallowed key entirely, not just its value.
func (p *Provider) allowlisted(tags map[string]string) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	if p.labelAllowlist == nil {
		return tags
	}
	out := make(map[string]string, len(tags))
	for k, v := range tags {
		if _, ok := p.labelAllowlist[k]; ok {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// validateName refuses a name Key Vault cannot hold: 1-127 characters of
// 0-9, a-z, A-Z and "-". It never echoes the input; the caller wraps the
// error with the ref.
func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: it is empty", ErrInvalidName)
	}
	if len(name) > maxNameLen {
		return fmt.Errorf("%w: it is longer than %d characters", ErrInvalidName, maxNameLen)
	}
	for _, r := range name {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '-':
			continue
		case r == '/':
			return fmt.Errorf(`%w: it contains "/", and a Key Vault secret name cannot be hierarchical`, ErrInvalidName)
		default:
			return fmt.Errorf(`%w: it contains a character outside 0-9, a-z, A-Z and "-"`, ErrInvalidName)
		}
	}
	return nil
}

// validateVaultURL refuses anything that is not an absolute https URL.
// Plain http would send the bearer token in the clear.
func validateVaultURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("azurekeyvault: config.%s is not a URL", ConfigVaultURL)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("azurekeyvault: config.%s must be an https:// URL, got scheme %q", ConfigVaultURL, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("azurekeyvault: config.%s has no host", ConfigVaultURL)
	}
	return nil
}

// refuseCredentialKeys fails when cfg carries credential material. The
// error names the key, never its value.
func refuseCredentialKeys(cfg providers.Config) error {
	for _, k := range refusedConfigKeys {
		if _, present := cfg[k]; present {
			return fmt.Errorf("%w: config.%s; use the workload-identity, managed-identity or environment auth method instead", ErrCredentialInConfig, k)
		}
	}
	return nil
}

// parseSecretID pulls the name and version out of a Key Vault object
// identifier ({vault}/secrets/{name}[/{version}]). It is used instead of
// azsecrets.ID's Name and Version helpers because those dereference the
// parse result without a nil check and panic on an identifier that is
// empty or shaped differently. ok is false for anything that is not a
// secret identifier, so such an entry can be skipped rather than trusted.
func parseSecretID(id *azsecrets.ID) (name string, version string, ok bool) {
	if id == nil {
		return "", "", false
	}
	u, err := url.Parse(string(*id))
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != idSecretsSegment || parts[1] == "" {
		return "", "", false
	}
	if len(parts) >= 3 {
		return parts[1], parts[2], true
	}
	return parts[1], "", true
}

// versionFromSet reads the new version out of a SetSecret response. The
// response also embeds the value, which is deliberately not read.
func versionFromSet(resp azsecrets.SetSecretResponse) providers.SecretVersion {
	out := providers.SecretVersion{CreatedAt: time.Now().UTC()}
	if _, version, ok := parseSecretID(resp.ID); ok {
		out.ID = version
	}
	if resp.Attributes != nil && resp.Attributes.Created != nil {
		out.CreatedAt = *resp.Attributes.Created
	}
	return out
}

// isNotFound reports whether err is a 404 from the service. StatusCode is
// the primary signal; the service error code is a secondary check because
// azcore documents ErrorCode as present only when the resource provider
// supplied it.
func isNotFound(err error) bool {
	var re *azcore.ResponseError
	if !errors.As(err, &re) {
		return false
	}
	return re.StatusCode == http.StatusNotFound || re.ErrorCode == errorCodeSecretNotFound
}

// isBase64ContentType reports whether a stored contentType declares the
// base64 wrap this connector writes, ignoring case and spacing.
func isBase64ContentType(ct string) bool {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(ct)), " ", "")
	return normalized == binaryContentType
}

// matchesAll returns true when every key/value in want is present in got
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

// tagsToLabels dereferences Key Vault's map[string]*string tags, skipping
// nil values.
// currentTags returns the tags on the secret's newest version, or nil
// when the secret does not exist yet.
//
// It reads them from the versions pager, which returns SecretProperties
// and no value, rather than from GetSecret. PutValue runs in the agent
// and is allowed to touch values, but there is no reason for a tag
// lookup to pull one into memory.
// valueVersion pulls the version out of the object identifier the Get
// response carries, so a read-modify-write can pass it as IfMatch
// (agent#73). Key Vault versions a secret per SetSecret, and the
// identifier is {vault}/secrets/{name}/{version}.
func valueVersion(resp azsecrets.GetSecretResponse) providers.SecretVersion {
	_, version, ok := parseSecretID(resp.ID)
	if !ok {
		return providers.SecretVersion{}
	}
	return providers.SecretVersion{ID: version, CreatedAt: attrCreated(resp.Attributes)}
}

func (p *Provider) currentTags(ctx context.Context, name string) (map[string]*string, error) {
	var (
		selected *azsecrets.SecretProperties
		created  time.Time
	)
	pager := p.client.NewListSecretPropertiesVersionsPager(name, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			if isNotFound(err) {
				// A secret being created for the first time has nothing
				// to carry forward, which is not an error.
				return nil, nil
			}
			return nil, err
		}
		for _, props := range page.Value {
			if props == nil {
				continue
			}
			if _, _, ok := parseSecretID(props.ID); !ok {
				continue
			}
			if at := attrCreated(props.Attributes); selected == nil || at.After(created) {
				selected, created = props, at
			}
		}
	}
	if selected == nil {
		return nil, nil
	}
	return selected.Tags, nil
}

func tagsToLabels(tags map[string]*string) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]string, len(tags))
	for k, v := range tags {
		if v != nil {
			out[k] = *v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func labelsToTags(labels map[string]string) map[string]*string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]*string, len(labels))
	for k, v := range labels {
		out[k] = &v
	}
	return out
}

// readTagFilter accepts either map[string]string or map[string]any (the
// latter is what comes out of a JSON unmarshal). Empty / nil / absent
// means "no filter". Non-string values fail loudly so a typo in chart
// values doesn't silently disable the safety net.
func readTagFilter(raw any) (map[string]string, error) {
	if raw == nil {
		return nil, nil
	}
	switch m := raw.(type) {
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
				return nil, fmt.Errorf("config.%s[%q] must be a string, got %T", ConfigTagFilter, k, v)
			}
			out[k] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("config.%s must be map[string]string, got %T", ConfigTagFilter, raw)
	}
}

// readLabelAllowlist accepts []string or []any of strings. Empty / nil /
// absent means "no allowlist" — every tag key is copied into Labels.
func readLabelAllowlist(raw any) (map[string]struct{}, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []string:
		if len(v) == 0 {
			return nil, nil
		}
		out := make(map[string]struct{}, len(v))
		for _, k := range v {
			out[k] = struct{}{}
		}
		return out, nil
	case []any:
		if len(v) == 0 {
			return nil, nil
		}
		out := make(map[string]struct{}, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("config.%s must be a list of strings, got element of type %T", ConfigLabelAllowlist, e)
			}
			out[s] = struct{}{}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("config.%s must be []string, got %T", ConfigLabelAllowlist, raw)
	}
}

// readBool accepts a bool or the string form a chart value often carries.
// Absent means false. Anything else fails loudly.
func readBool(raw any, key string) (bool, error) {
	switch v := raw.(type) {
	case nil:
		return false, nil
	case bool:
		return v, nil
	case string:
		if v == "" {
			return false, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("config.%s must be a bool, got %q", key, v)
		}
		return b, nil
	default:
		return false, fmt.Errorf("config.%s must be a bool, got %T", key, raw)
	}
}

func attrCreated(a *azsecrets.SecretAttributes) time.Time {
	if a == nil {
		return time.Time{}
	}
	return derefTime(a.Created)
}

func attrUpdated(a *azsecrets.SecretAttributes) time.Time {
	if a == nil {
		return time.Time{}
	}
	return derefTime(a.Updated)
}

func stringFromCfg(cfg providers.Config, key string) string {
	if v, ok := cfg[key].(string); ok {
		return v
	}
	return ""
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
