package vault

import (
	"encoding/json"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/secrets-bridge/core/providers"
)

// agent#73: KV v2 returns data and metadata in one response, so the
// version these exact bytes came from needs no second call and has no
// window in which it could move on.
func TestGetValue_ReportsTheVersionItRead(t *testing.T) {
	fl := &fakeLogical{readResp: map[string]*vaultapi.Secret{
		"kv/data/db": {Data: map[string]any{
			"data":     map[string]any{"DB_PASSWORD": "hunter2"},
			"metadata": map[string]any{"version": json.Number("4")},
		}},
	}}
	p := newTestProvider(fl, "")
	got, err := p.GetValue(t.Context(), providers.SecretRef{Name: "db"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if got.Version.ID != "4" {
		t.Fatalf("Version.ID = %q, want \"4\"", got.Version.ID)
	}
}

// An absent or odd metadata block leaves the version empty rather than
// inventing one: an empty IfMatch means no precondition, a wrong one
// would refuse every write.
func TestReadVersionFromMetadata_ShapesItTolerates(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]any
		want string
	}{
		{"json.Number", map[string]any{"metadata": map[string]any{"version": json.Number("9")}}, "9"},
		{"string", map[string]any{"metadata": map[string]any{"version": "9"}}, "9"},
		{"float64", map[string]any{"metadata": map[string]any{"version": float64(9)}}, "9"},
		{"no metadata", map[string]any{"data": map[string]any{}}, ""},
		{"metadata not an object", map[string]any{"metadata": "nope"}, ""},
		{"version absent", map[string]any{"metadata": map[string]any{}}, ""},
		{"version an odd type", map[string]any{"metadata": map[string]any{"version": []any{1}}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := readVersionFromMetadata(c.in); got != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
		})
	}
}
