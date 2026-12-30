package awsparameterstore

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/secrets-bridge/core/providers"
)

// agent#73: a read-modify-write can only be made safe if the read says
// which version it read. GetValue used to return bytes with no version,
// so the agent's patch flow could only overwrite.
func TestGetValue_ReportsTheVersionItRead(t *testing.T) {
	f := &fakeSSM{get: func(*ssm.GetParameterInput) (*ssm.GetParameterOutput, error) {
		return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{
			Value:   aws.String("hunter2"),
			Version: 7,
		}}, nil
	}}
	p := newProvider(t, f, nil)
	got, err := p.GetValue(context.Background(), providers.SecretRef{Name: "db"})
	if err != nil {
		t.Fatalf("GetValue: %v", err)
	}
	if got.Version.ID != "7" {
		t.Fatalf("Version.ID = %q, want \"7\"", got.Version.ID)
	}
}
