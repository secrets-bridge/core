// Package awsparameterstore implements providers.Provider against AWS
// Systems Manager Parameter Store.
//
// Parameter Store is not AWS Secrets Manager with a different name, and
// the differences are the reason this is a separate connector rather
// than a flag on the other one:
//
//   - A parameter has a Type. Only SecureString is encrypted; String
//     and StringList sit in the API, in CloudTrail and in every
//     console view as plaintext. Writing a secret into a String
//     parameter is the Parameter Store equivalent of the bug core#32
//     fixed, so this connector writes SecureString and refuses to
//     overwrite a plaintext parameter unless an operator says so.
//   - Names form a path hierarchy (/team-alpha/uat/db). The path is the
//     natural scope boundary, it is what IAM policies are written
//     against, and GetParametersByPath and DescribeParameters both
//     enforce it server-side. ConfigPathPrefix is required for that
//     reason: without it ListMetadata would enumerate every parameter
//     in the account.
//   - Tags are not returned with parameter metadata. Reading them costs
//     one ListTagsForResource call per parameter, with no batch API, so
//     tag reads are opt-in rather than silently N+1.
//   - There is no binary field. A value that is not valid UTF-8 cannot
//     be stored, and is refused rather than quietly mangled.
//
// Metadata and value separation is enforced by API choice, not by
// discipline. GetMetadata and ListMetadata call DescribeParameters,
// which returns ParameterMetadata, a type with no Value field at all.
// Nothing in the control-plane path can read a value even by mistake.
package awsparameterstore

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/secrets-bridge/core/providers"
)

// Kind is the provider type string. It mirrors aws-sm's naming.
const Kind = "aws-ps"

// Config keys recognised by New.
const (
	// ConfigRegion is the AWS region. Required.
	ConfigRegion = "region"
	// ConfigRoleArn is an optional role to assume.
	ConfigRoleArn = "roleArn"
	// ConfigEndpoint overrides the service endpoint, for LocalStack or a
	// VPC endpoint.
	ConfigEndpoint = "endpoint"
	// ConfigPathPrefix bounds every name this provider can reach, for
	// example "/team-alpha/uat". Required: an unbounded ListMetadata
	// would enumerate every parameter in the account. A ref naming a
	// path outside the prefix is refused rather than resolved.
	ConfigPathPrefix = "pathPrefix"
	// ConfigRecursive lists parameters below the prefix at any depth.
	// Default true; false lists only the prefix's immediate children.
	ConfigRecursive = "recursive"
	// ConfigTags reads each parameter's tags during ListMetadata. Off by
	// default because it costs one ListTagsForResource call per
	// parameter and Parameter Store has no batch tag API. Setting
	// ConfigTagFilter turns it on regardless, since the filter cannot be
	// applied without them.
	ConfigTags = "tags"
	// ConfigTagFilter is a map[string]string of tags a parameter MUST
	// carry to be returned from ListMetadata. ANDed with
	// ProviderScope.LabelSelector. Matched against the full tag set,
	// before ConfigLabelAllowlist narrows what is exposed.
	ConfigTagFilter = "tagFilter"
	// ConfigLabelAllowlist lists tag keys allowed to propagate into
	// SecretMetadata.Labels. Empty means every key is copied.
	ConfigLabelAllowlist = "labelAllowlist"
	// ConfigTier selects the parameter tier for writes: "Standard"
	// (default), "Advanced" or "Intelligent-Tiering".
	ConfigTier = "tier"
	// ConfigKMSKeyID names the KMS key that encrypts SecureString
	// writes. Empty uses the account's alias/aws/ssm key.
	ConfigKMSKeyID = "kmsKeyID"
	// ConfigAllowPlaintext permits overwriting a String or StringList
	// parameter, which leaves the value readable to anyone with
	// ssm:GetParameter and records it in CloudTrail. Off by default.
	ConfigAllowPlaintext = "allowPlaintext"
)

// textContentType is the only content type this connector produces.
// Parameter Store stores strings and has no binary field, so there is
// no second case to get wrong the way awssecretsmanager had with
// SecretBinary (core#32).
const textContentType = "text/plain"

// Errors specific to this connector.
var (
	// ErrPlaintextParameter is returned when a write targets an existing
	// String or StringList parameter. AWS does not allow changing a
	// parameter's type on overwrite, so writing would store the secret
	// in plaintext. ConfigAllowPlaintext overrides it.
	ErrPlaintextParameter = errors.New("awsparameterstore: parameter is stored as plaintext")
	// ErrNotText is returned for a value that is not valid UTF-8.
	// Parameter Store has no binary field.
	ErrNotText = errors.New("awsparameterstore: value is not valid UTF-8 text and Parameter Store has no binary field")
	// ErrOutsidePrefix is returned when a ref resolves outside
	// ConfigPathPrefix.
	ErrOutsidePrefix = errors.New("awsparameterstore: name resolves outside the configured pathPrefix")
	// ErrInvalidConfig is returned for malformed configuration.
	ErrInvalidConfig = errors.New("awsparameterstore: invalid configuration")
)

// Register adds this provider to r. There is no init(): the caller
// builds the registry at startup.
func Register(r *providers.Registry) {
	r.Register(Kind, New)
}

// ssmClient is the slice of the SDK this connector uses. The real
// client satisfies it; tests inject a fake.
type ssmClient interface {
	GetParameter(context.Context, *ssm.GetParameterInput, ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
	PutParameter(context.Context, *ssm.PutParameterInput, ...func(*ssm.Options)) (*ssm.PutParameterOutput, error)
	DescribeParameters(context.Context, *ssm.DescribeParametersInput, ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error)
	ListTagsForResource(context.Context, *ssm.ListTagsForResourceInput, ...func(*ssm.Options)) (*ssm.ListTagsForResourceOutput, error)
}

type settings struct {
	pathPrefix     string
	recursive      bool
	tags           bool
	tagFilter      map[string]string
	labelAllowlist map[string]struct{}
	tier           ssmtypes.ParameterTier
	kmsKeyID       string
	allowPlaintext bool
}

// Provider is the Parameter Store connector.
type Provider struct {
	client ssmClient
	set    settings
}

// New builds a Provider from cfg.
func New(ctx context.Context, cfg providers.Config) (providers.Provider, error) {
	set, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}

	region := stringFromCfg(cfg, ConfigRegion)
	if region == "" {
		return nil, fmt.Errorf("%w: %s is required", ErrInvalidConfig, ConfigRegion)
	}

	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(region)}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("awsparameterstore: load AWS config: %w", err)
	}
	if role := stringFromCfg(cfg, ConfigRoleArn); role != "" {
		awsCfg.Credentials = aws.NewCredentialsCache(
			stscreds.NewAssumeRoleProvider(sts.NewFromConfig(awsCfg), role))
	}

	var clientOpts []func(*ssm.Options)
	if ep := stringFromCfg(cfg, ConfigEndpoint); ep != "" {
		clientOpts = append(clientOpts, func(o *ssm.Options) { o.BaseEndpoint = aws.String(ep) })
	}
	return &Provider{client: ssm.NewFromConfig(awsCfg, clientOpts...), set: set}, nil
}

func parseConfig(cfg providers.Config) (settings, error) {
	prefix := stringFromCfg(cfg, ConfigPathPrefix)
	if strings.TrimSpace(prefix) == "" {
		return settings{}, fmt.Errorf("%w: %s is required; without it ListMetadata would enumerate every parameter in the account",
			ErrInvalidConfig, ConfigPathPrefix)
	}
	prefix, err := normalizePrefix(prefix)
	if err != nil {
		return settings{}, err
	}

	recursive, err := readBool(cfg[ConfigRecursive], ConfigRecursive, true)
	if err != nil {
		return settings{}, err
	}
	readTags, err := readBool(cfg[ConfigTags], ConfigTags, false)
	if err != nil {
		return settings{}, err
	}
	allowPlaintext, err := readBool(cfg[ConfigAllowPlaintext], ConfigAllowPlaintext, false)
	if err != nil {
		return settings{}, err
	}

	filter, err := readStringMap(cfg[ConfigTagFilter], ConfigTagFilter)
	if err != nil {
		return settings{}, err
	}
	// A tag filter cannot be applied without reading tags. Turning the
	// read on implicitly beats silently returning everything.
	if len(filter) > 0 {
		readTags = true
	}

	allow, err := readStringList(cfg[ConfigLabelAllowlist], ConfigLabelAllowlist)
	if err != nil {
		return settings{}, err
	}
	var allowSet map[string]struct{}
	if len(allow) > 0 {
		allowSet = make(map[string]struct{}, len(allow))
		for _, k := range allow {
			allowSet[k] = struct{}{}
		}
	}

	tier, err := readTier(stringFromCfg(cfg, ConfigTier))
	if err != nil {
		return settings{}, err
	}

	return settings{
		pathPrefix:     prefix,
		recursive:      recursive,
		tags:           readTags,
		tagFilter:      filter,
		labelAllowlist: allowSet,
		tier:           tier,
		kmsKeyID:       stringFromCfg(cfg, ConfigKMSKeyID),
		allowPlaintext: allowPlaintext,
	}, nil
}

// normalizePrefix returns the prefix with a leading slash and no
// trailing slash, so joining is unambiguous. "/" alone is refused: it
// is the whole account, which is what ConfigPathPrefix exists to stop.
func normalizePrefix(p string) (string, error) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	if p == "/" || p == "." {
		return "", fmt.Errorf("%w: %s must name a path below the root; %q would reach every parameter in the account",
			ErrInvalidConfig, ConfigPathPrefix, p)
	}
	if strings.Contains(p, "..") {
		return "", fmt.Errorf("%w: %s must not contain \"..\"", ErrInvalidConfig, ConfigPathPrefix)
	}
	return p, nil
}

// resolve turns a ref into a full parameter name and checks it against
// the prefix. A ref may be absolute (already under the prefix) or
// relative to it; either way it has to land inside.
func (p *Provider) resolve(ref providers.SecretRef) (string, error) {
	name := strings.TrimSpace(ref.Name)
	if name == "" {
		return "", fmt.Errorf("%w: ref has no name", ErrInvalidConfig)
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: %q contains \"..\"", ErrOutsidePrefix, name)
	}
	full := name
	if !strings.HasPrefix(name, "/") {
		full = p.set.pathPrefix + "/" + name
	}
	full = path.Clean(full)
	if full != p.set.pathPrefix && !strings.HasPrefix(full, p.set.pathPrefix+"/") {
		return "", fmt.Errorf("%w: %q is not under %q", ErrOutsidePrefix, full, p.set.pathPrefix)
	}
	return full, nil
}

// GetMetadata describes one parameter. It calls DescribeParameters,
// whose ParameterMetadata carries no value, rather than GetParameter.
func (p *Provider) GetMetadata(ctx context.Context, ref providers.SecretRef) (providers.SecretMetadata, error) {
	name, err := p.resolve(ref)
	if err != nil {
		return providers.SecretMetadata{}, err
	}
	md, err := p.describeOne(ctx, name)
	if err != nil {
		return providers.SecretMetadata{}, err
	}
	out := p.metadataFrom(md, ref.Scope)
	if p.set.tags {
		tags, err := p.tagsFor(ctx, name)
		if err != nil {
			return providers.SecretMetadata{}, err
		}
		out.Labels = p.exposeLabels(tags)
	}
	return out, nil
}

func (p *Provider) describeOne(ctx context.Context, name string) (ssmtypes.ParameterMetadata, error) {
	out, err := p.client.DescribeParameters(ctx, &ssm.DescribeParametersInput{
		ParameterFilters: []ssmtypes.ParameterStringFilter{{
			Key:    aws.String("Name"),
			Option: aws.String("Equals"),
			Values: []string{name},
		}},
		MaxResults: aws.Int32(1),
	})
	if err != nil {
		if isNotFound(err) {
			return ssmtypes.ParameterMetadata{}, fmt.Errorf("awsparameterstore: %s: %w", name, providers.ErrNotFound)
		}
		return ssmtypes.ParameterMetadata{}, fmt.Errorf("awsparameterstore: describe %s: %w", name, err)
	}
	if len(out.Parameters) == 0 {
		return ssmtypes.ParameterMetadata{}, fmt.Errorf("awsparameterstore: %s: %w", name, providers.ErrNotFound)
	}
	return out.Parameters[0], nil
}

// ListMetadata enumerates parameters under the configured prefix.
func (p *Provider) ListMetadata(ctx context.Context, scope providers.ProviderScope) ([]providers.SecretMetadata, error) {
	option := "OneLevel"
	if p.set.recursive {
		option = "Recursive"
	}
	in := &ssm.DescribeParametersInput{
		ParameterFilters: []ssmtypes.ParameterStringFilter{{
			Key:    aws.String("Path"),
			Option: aws.String(option),
			Values: []string{p.set.pathPrefix},
		}},
	}

	var out []providers.SecretMetadata
	for {
		page, err := p.client.DescribeParameters(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("awsparameterstore: list under %s: %w", p.set.pathPrefix, err)
		}
		for _, md := range page.Parameters {
			name := derefString(md.Name)
			entry := p.metadataFrom(md, scope.Scope)

			// Tags are a separate call per parameter, so they are only
			// read when something needs them.
			if p.set.tags {
				tags, err := p.tagsFor(ctx, name)
				if err != nil {
					return nil, err
				}
				// Filter on the FULL tag set, then expose only the
				// allowlisted keys. Narrowing what a catalog view shows
				// must not narrow what it finds.
				if !matchesAll(tags, p.set.tagFilter) || !matchesAll(tags, scope.LabelSelector) {
					continue
				}
				entry.Labels = p.exposeLabels(tags)
			} else if len(scope.LabelSelector) > 0 {
				// The caller asked to filter on labels we were told not
				// to read. Returning everything would silently ignore
				// the selector.
				return nil, fmt.Errorf("%w: scope carries a label selector but %s is off; set %s=true to read tags",
					ErrInvalidConfig, ConfigTags, ConfigTags)
			}
			out = append(out, entry)
		}
		if page.NextToken == nil || *page.NextToken == "" {
			break
		}
		in.NextToken = page.NextToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref.Name < out[j].Ref.Name })
	return out, nil
}

// GetValue reads and decrypts one parameter. Agent only.
func (p *Provider) GetValue(ctx context.Context, ref providers.SecretRef) (providers.SecretValue, error) {
	name, err := p.resolve(ref)
	if err != nil {
		return providers.SecretValue{}, err
	}
	lookup := name
	if ref.Version != "" {
		// Parameter Store addresses a version with name:version.
		lookup = name + ":" + ref.Version
	}
	out, err := p.client.GetParameter(ctx, &ssm.GetParameterInput{
		Name:           aws.String(lookup),
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		if isNotFound(err) {
			return providers.SecretValue{}, fmt.Errorf("awsparameterstore: %s: %w", name, providers.ErrNotFound)
		}
		return providers.SecretValue{}, fmt.Errorf("awsparameterstore: get %s: %w", name, err)
	}
	if out.Parameter == nil {
		return providers.SecretValue{}, fmt.Errorf("awsparameterstore: %s: %w", name, providers.ErrNotFound)
	}
	return providers.SecretValue{
		Bytes:       []byte(derefString(out.Parameter.Value)),
		ContentType: textContentType,
		Version: providers.SecretVersion{
			ID:        strconv.FormatInt(out.Parameter.Version, 10),
			CreatedAt: derefTime(out.Parameter.LastModifiedDate),
		},
	}, nil
}

// PutValue writes a new version as a SecureString. Agent only.
func (p *Provider) PutValue(ctx context.Context, ref providers.SecretRef, value providers.SecretValue, opts providers.PutOptions) (providers.SecretVersion, error) {
	name, err := p.resolve(ref)
	if err != nil {
		return providers.SecretVersion{}, err
	}
	if !utf8.Valid(value.Bytes) {
		return providers.SecretVersion{}, fmt.Errorf("awsparameterstore: put %s: %w", name, ErrNotText)
	}

	// AWS does not allow changing a parameter's type on overwrite, so an
	// existing String or StringList would keep the new value in
	// plaintext. Read the type first and refuse rather than write it.
	existing, err := p.describeOne(ctx, name)
	switch {
	case err == nil:
		if t := existing.Type; t == ssmtypes.ParameterTypeString || t == ssmtypes.ParameterTypeStringList {
			if !p.set.allowPlaintext {
				return providers.SecretVersion{}, fmt.Errorf(
					"awsparameterstore: put %s: %w as %s; overwriting would leave the value readable to anyone with ssm:GetParameter. Recreate it as SecureString, or set %s=true to accept that",
					name, ErrPlaintextParameter, t, ConfigAllowPlaintext)
			}
		}
	case errors.Is(err, providers.ErrNotFound):
		// New parameter: SecureString below, no question to ask.
	default:
		return providers.SecretVersion{}, err
	}

	in := &ssm.PutParameterInput{
		Name:      aws.String(name),
		Value:     aws.String(string(value.Bytes)),
		Type:      ssmtypes.ParameterTypeSecureString,
		Overwrite: aws.Bool(true),
		Tier:      p.set.tier,
	}
	if p.set.kmsKeyID != "" {
		in.KeyId = aws.String(p.set.kmsKeyID)
	}
	// Tags cannot be sent with Overwrite=true; AWS refuses the
	// combination. Labels are applied separately below.
	res, err := p.client.PutParameter(ctx, in)
	if err != nil {
		return providers.SecretVersion{}, fmt.Errorf("awsparameterstore: put %s: %w", name, err)
	}
	return providers.SecretVersion{
		ID:        strconv.FormatInt(res.Version, 10),
		CreatedAt: time.Time{},
	}, nil
}

func (p *Provider) metadataFrom(md ssmtypes.ParameterMetadata, scope string) providers.SecretMetadata {
	return providers.SecretMetadata{
		Ref: providers.SecretRef{
			Provider: Kind,
			Scope:    scope,
			Name:     derefString(md.Name),
		},
		Version: providers.SecretVersion{
			ID:        strconv.FormatInt(md.Version, 10),
			CreatedAt: derefTime(md.LastModifiedDate),
		},
		// Every parameter this connector writes is a SecureString, and
		// Parameter Store has no binary field at all, so the value is
		// always text. Checksum stays empty: DescribeParameters does not
		// expose one, and the agent computes it after GetValue so the
		// control plane never has to read a value to detect a change.
		ContentType: textContentType,
		UpdatedAt:   derefTime(md.LastModifiedDate),
	}
}

func (p *Provider) tagsFor(ctx context.Context, name string) (map[string]string, error) {
	out, err := p.client.ListTagsForResource(ctx, &ssm.ListTagsForResourceInput{
		ResourceType: ssmtypes.ResourceTypeForTaggingParameter,
		ResourceId:   aws.String(name),
	})
	if err != nil {
		if isNotFound(err) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("awsparameterstore: list tags for %s: %w", name, err)
	}
	tags := make(map[string]string, len(out.TagList))
	for _, t := range out.TagList {
		tags[derefString(t.Key)] = derefString(t.Value)
	}
	return tags, nil
}

// exposeLabels applies ConfigLabelAllowlist. It runs AFTER filtering,
// never before.
func (p *Provider) exposeLabels(tags map[string]string) map[string]string {
	if p.set.labelAllowlist == nil {
		return tags
	}
	out := make(map[string]string, len(p.set.labelAllowlist))
	for k, v := range tags {
		if _, ok := p.set.labelAllowlist[k]; ok {
			out[k] = v
		}
	}
	return out
}

func matchesAll(got, want map[string]string) bool {
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func readTier(s string) (ssmtypes.ParameterTier, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "standard":
		return ssmtypes.ParameterTierStandard, nil
	case "advanced":
		return ssmtypes.ParameterTierAdvanced, nil
	case "intelligent-tiering":
		return ssmtypes.ParameterTierIntelligentTiering, nil
	default:
		return "", fmt.Errorf("%w: %s must be Standard, Advanced or Intelligent-Tiering, got %q",
			ErrInvalidConfig, ConfigTier, s)
	}
}

func isNotFound(err error) bool {
	var nf *ssmtypes.ParameterNotFound
	if errors.As(err, &nf) {
		return true
	}
	var iv *ssmtypes.InvalidResourceId
	return errors.As(err, &iv)
}

func stringFromCfg(cfg providers.Config, key string) string {
	s, _ := cfg[key].(string)
	return s
}

// readBool accepts a bool or "true"/"false", so chart values and JSON
// both work. Anything else fails loudly rather than leaving an opt-in
// quietly off.
func readBool(raw any, key string, def bool) (bool, error) {
	switch v := raw.(type) {
	case nil:
		return def, nil
	case bool:
		return v, nil
	case string:
		if strings.TrimSpace(v) == "" {
			return def, nil
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return false, fmt.Errorf("%w: %s must be a bool, got %q", ErrInvalidConfig, key, v)
		}
		return b, nil
	default:
		return false, fmt.Errorf("%w: %s must be a bool, got %T", ErrInvalidConfig, key, raw)
	}
}

func readStringList(raw any, key string) ([]string, error) {
	switch v := raw.(type) {
	case nil:
		return nil, nil
	case []string:
		return append([]string(nil), v...), nil
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("%w: %s must be a list of strings, got element of type %T", ErrInvalidConfig, key, e)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %s must be []string, got %T", ErrInvalidConfig, key, raw)
	}
}

func readStringMap(raw any, key string) (map[string]string, error) {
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
				return nil, fmt.Errorf("%w: %s[%q] must be a string, got %T", ErrInvalidConfig, key, k, v)
			}
			out[k] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %s must be a map of string to string, got %T", ErrInvalidConfig, key, raw)
	}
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
