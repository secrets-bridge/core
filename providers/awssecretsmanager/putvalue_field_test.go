package awssecretsmanager

import (
	"errors"
	"strings"
	"testing"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/secrets-bridge/core/providers"
)

// Tests for core#32: PutValue writes text to SecretString and binary to
// SecretBinary, and an existing secret keeps the field it already uses.

const jsonBundle = `{"DB_PASSWORD":"s3cr3t","DB_USER":"svc"}`

func putRef() providers.SecretRef {
	return providers.SecretRef{Provider: Kind, Name: "team-alpha/uat/db"}
}

func jsonValue() providers.SecretValue {
	return providers.SecretValue{Bytes: []byte(jsonBundle), ContentType: "application/json"}
}

// wroteString fails unless the put wrote want to SecretString and left
// SecretBinary empty.
func wroteString(t *testing.T, s *string, b []byte, want string) {
	t.Helper()
	if s == nil || *s != want {
		t.Fatalf("SecretString = %v, want the text value", s)
	}
	if b != nil {
		t.Fatalf("SecretBinary set (%d bytes) for a text value", len(b))
	}
}

func TestPutValue_NewTextSecretWritesSecretString(t *testing.T) {
	fc := &fakeClient{
		getErr:     &smtypes.ResourceNotFoundException{},
		putErr:     &smtypes.ResourceNotFoundException{},
		createResp: &secretsmanager.CreateSecretOutput{VersionId: awsv2.String("v1")},
	}
	if _, err := newTestProvider(fc).PutValue(t.Context(), putRef(), jsonValue(), providers.PutOptions{ContentType: "application/json"}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	wroteString(t, fc.lastPut.SecretString, fc.lastPut.SecretBinary, jsonBundle)
	wroteString(t, fc.lastCreate.SecretString, fc.lastCreate.SecretBinary, jsonBundle)
}

func TestPutValue_ExistingTextSecretStaysSecretString(t *testing.T) {
	fc := &fakeClient{
		getResp: &secretsmanager.GetSecretValueOutput{SecretString: awsv2.String(`{"OLD":"1"}`)},
		putResp: &secretsmanager.PutSecretValueOutput{VersionId: awsv2.String("v2")},
	}
	// Even a value marked binary stays text when the secret is text.
	v := providers.SecretValue{Bytes: []byte(jsonBundle), ContentType: "application/octet-stream"}
	if _, err := newTestProvider(fc).PutValue(t.Context(), putRef(), v, providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	wroteString(t, fc.lastPut.SecretString, fc.lastPut.SecretBinary, jsonBundle)
	if fc.lastGet == nil || *fc.lastGet.SecretId != "team-alpha/uat/db" || fc.lastGet.VersionId != nil {
		t.Fatalf("probe read = %+v, want the current version of the same secret", fc.lastGet)
	}
}

func TestPutValue_ExistingBinarySecretStaysSecretBinary(t *testing.T) {
	old := []byte{0x00, 0xff, 0x10}
	fc := &fakeClient{
		getResp: &secretsmanager.GetSecretValueOutput{SecretBinary: old},
		putResp: &secretsmanager.PutSecretValueOutput{VersionId: awsv2.String("v2")},
	}
	if _, err := newTestProvider(fc).PutValue(t.Context(), putRef(), jsonValue(), providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	if fc.lastPut.SecretString != nil || string(fc.lastPut.SecretBinary) != jsonBundle {
		t.Fatalf("put = string %v binary %d bytes, want the binary field kept", fc.lastPut.SecretString, len(fc.lastPut.SecretBinary))
	}
	for i, b := range old {
		if b != 0 {
			t.Fatalf("probe value byte %d not zeroed", i)
		}
	}
}

func TestPutValue_NewBinaryValueWritesSecretBinary(t *testing.T) {
	for name, v := range map[string]providers.SecretValue{
		"octet-stream":       {Bytes: []byte("looks like text"), ContentType: "application/octet-stream"},
		"not UTF-8, no type": {Bytes: []byte{0xff, 0xfe, 0x00}},
		"not UTF-8 but json": {Bytes: []byte{0xc3, 0x28}, ContentType: "application/json"},
	} {
		t.Run(name, func(t *testing.T) {
			fc := &fakeClient{
				getErr:     &smtypes.ResourceNotFoundException{},
				putErr:     &smtypes.ResourceNotFoundException{},
				createResp: &secretsmanager.CreateSecretOutput{VersionId: awsv2.String("v1")},
			}
			if _, err := newTestProvider(fc).PutValue(t.Context(), putRef(), v, providers.PutOptions{}); err != nil {
				t.Fatalf("PutValue: %v", err)
			}
			if fc.lastPut.SecretString != nil || fc.lastPut.SecretBinary == nil {
				t.Fatal("put did not use SecretBinary")
			}
			if fc.lastCreate.SecretString != nil || fc.lastCreate.SecretBinary == nil {
				t.Fatal("create did not use SecretBinary")
			}
		})
	}
}

func TestPutValue_TextSecretRefusesNonUTF8(t *testing.T) {
	fc := &fakeClient{getResp: &secretsmanager.GetSecretValueOutput{SecretString: awsv2.String("old")}}
	v := providers.SecretValue{Bytes: []byte{0xff, 0xfe}, ContentType: "application/octet-stream"}
	_, err := newTestProvider(fc).PutValue(t.Context(), putRef(), v, providers.PutOptions{})
	if !errors.Is(err, errNotText) {
		t.Fatalf("err = %v, want errNotText", err)
	}
	if fc.lastPut != nil || fc.lastCreate != nil {
		t.Fatal("a write was attempted after refusing")
	}
	if strings.Contains(err.Error(), "old") {
		t.Fatalf("error carries the current value: %v", err)
	}
}

func TestPutValue_UnreadableCurrentVersionFallsBackToTheValue(t *testing.T) {
	fc := &fakeClient{
		getErr:  errors.New("AccessDeniedException: not allowed to read"),
		putResp: &secretsmanager.PutSecretValueOutput{VersionId: awsv2.String("v2")},
	}
	if _, err := newTestProvider(fc).PutValue(t.Context(), putRef(), jsonValue(), providers.PutOptions{}); err != nil {
		t.Fatalf("PutValue: %v", err)
	}
	wroteString(t, fc.lastPut.SecretString, fc.lastPut.SecretBinary, jsonBundle)
}

func TestFieldFor(t *testing.T) {
	text := []byte(`{"k":"v"}`)
	cases := []struct {
		name string
		v    providers.SecretValue
		opts providers.PutOptions
		want secretField
	}{
		{"json", providers.SecretValue{Bytes: text, ContentType: "application/json"}, providers.PutOptions{}, fieldString},
		{"json with charset", providers.SecretValue{Bytes: text, ContentType: "application/json; charset=utf-8"}, providers.PutOptions{}, fieldString},
		{"text upper case", providers.SecretValue{Bytes: text, ContentType: "TEXT/PLAIN"}, providers.PutOptions{}, fieldString},
		{"no type, UTF-8", providers.SecretValue{Bytes: text}, providers.PutOptions{}, fieldString},
		{"type from opts", providers.SecretValue{Bytes: text}, providers.PutOptions{ContentType: "application/octet-stream"}, fieldBinary},
		{"value type wins over opts", providers.SecretValue{Bytes: text, ContentType: "text/plain"}, providers.PutOptions{ContentType: "application/octet-stream"}, fieldString},
		{"octet-stream", providers.SecretValue{Bytes: text, ContentType: "application/octet-stream"}, providers.PutOptions{}, fieldBinary},
		{"not UTF-8", providers.SecretValue{Bytes: []byte{0xff}, ContentType: "text/plain"}, providers.PutOptions{}, fieldBinary},
	}
	for _, c := range cases {
		if got := fieldFor(c.v, c.opts); got != c.want {
			t.Errorf("%s: fieldFor = %v, want %v", c.name, got, c.want)
		}
	}
}
