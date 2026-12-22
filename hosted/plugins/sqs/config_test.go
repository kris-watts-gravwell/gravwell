package sqs

import (
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

func TestConfig_Verify(t *testing.T) {
	t.Parallel()

	invalidFallbackUUID := "not-a-uuid"

	tests := []struct {
		name     string
		cfg      Config
		wantErr  bool
		wantUUID string
	}{
		{
			name: "valid config",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "static",
				AKID:             "akid",
				Secret:           "secret",
			},
			wantErr:  false,
			wantUUID: defaultIngesterUUIDStr,
		},
		{
			name: "valid with explicit UUID",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "static",
				AKID:             "akid",
				Secret:           "secret",
				BaseConfig:       hosted.BaseConfig{Ingester_UUID: "550e8400-e29b-41d4-a716-446655440000"},
			},
			wantErr:  false,
			wantUUID: "550e8400-e29b-41d4-a716-446655440000",
		},
		{
			name: "valid environment credentials",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "environment",
			},
			wantErr:  false,
			wantUUID: defaultIngesterUUIDStr,
		},
		{
			name: "valid ec2role credentials",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "ec2role",
			},
			wantErr:  false,
			wantUUID: defaultIngesterUUIDStr,
		},
		{
			name: "missing queue url",
			cfg: Config{
				Region:           "us-east-1",
				Credentials_Type: "static",
				AKID:             "akid",
				Secret:           "secret",
			},
			wantErr: true,
		},
		{
			name: "missing region",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Credentials_Type: "static",
				AKID:             "akid",
				Secret:           "secret",
			},
			wantErr: true,
		},
		{
			name: "invalid credentials type",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "bogus",
			},
			wantErr: true,
		},
		{
			name: "static credentials missing AKID",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "static",
				Secret:           "secret",
			},
			wantErr: true,
		},
		{
			name: "static credentials missing secret",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "static",
				AKID:             "akid",
			},
			wantErr: true,
		},
		{
			name: "invalid fallback UUID",
			cfg: Config{
				Queue_URL:        "https://sqs.us-east-1.amazonaws.com/123456789012/queue",
				Region:           "us-east-1",
				Credentials_Type: "static",
				AKID:             "akid",
				Secret:           "secret",
				BaseConfig:       hosted.BaseConfig{Ingester_UUID: invalidFallbackUUID},
			},
			wantErr:  true,
			wantUUID: invalidFallbackUUID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := tt.cfg
			err := cfg.Verify()
			if (err != nil) != tt.wantErr {
				t.Errorf("Config.Verify() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantUUID != "" && cfg.Ingester_UUID != tt.wantUUID {
				t.Errorf("Ingester_UUID = %q, want %q", cfg.Ingester_UUID, tt.wantUUID)
			}
		})
	}
}

func TestConfig_Tags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
		want []string
	}{
		{
			name: "default tag",
			cfg:  Config{},
			want: []string{"default"},
		},
		{
			name: "custom tag",
			cfg:  Config{SingleTagConfig: hosted.SingleTagConfig{Tag_Name: "sqs-orders"}},
			want: []string{"sqs-orders"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.cfg.Tags()
			if len(got) != len(tt.want) {
				t.Fatalf("Tags() = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("Tags()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestCredentialsTypeIsLocalOnly keeps a configuration from a webserver off the AWS
// identity of the ingester's own host.  With environment or ec2role credentials the queue
// is read, and its messages deleted, as whatever role the host has, so whoever configures
// runners could reach every queue that role can.  A config file may still choose them.
func TestCredentialsTypeIsLocalOnly(t *testing.T) {
	var n dynamic.NopManager
	if err := n.RegisterKind(`SQS`, false, Config{}); err != nil {
		t.Fatal(err)
	}
	for _, v := range n.Kinds()[0].Variables {
		if v.Name == `Credentials-Type` {
			t.Fatal("Credentials-Type is advertised to the webserver")
		}
	}

	remote := func(extra ...dynamic.Variable) dynamic.RunnerDefinition {
		return dynamic.RunnerDefinition{Kind: `SQS`, Name: `q`, UUID: uuid.New(), Variables: append([]dynamic.Variable{
			{Name: `Queue-URL`, Type: `string`, Value: `https://sqs.us-east-1.amazonaws.com/111122223333/q`},
			{Name: `Region`, Type: `string`, Value: `us-east-1`},
			{Name: `Tag-Name`, Type: `string`, Value: `sqs`},
		}, extra...)}
	}
	for _, ct := range []string{`ec2role`, `environment`, `static`} {
		rd := remote(dynamic.Variable{Name: `Credentials-Type`, Type: `string`, Value: ct})
		if err := n.Validate(rd); err == nil {
			t.Errorf("a remote definition setting Credentials-Type=%s was accepted", ct)
		}
	}
	// with the choice gone a remote definition is static, so it has to bring a key
	if err := n.Validate(remote()); err == nil {
		t.Error("a remote definition with no credentials was accepted")
	}
	if err := n.Validate(remote(
		dynamic.Variable{Name: `AKID`, Type: `string`, Value: `AKIAEXAMPLE`},
		dynamic.Variable{Name: `Secret`, Type: `secret`, Value: `shh`},
	)); err != nil {
		t.Errorf("a remote definition with static credentials was refused: %v", err)
	}

	// a config file on the host still picks whichever it likes
	for _, ct := range []string{`ec2role`, `environment`} {
		c := Config{Queue_URL: `https://sqs.us-east-1.amazonaws.com/111122223333/q`, Region: `us-east-1`, Credentials_Type: ct}
		c.Tag_Name = `sqs`
		if err := c.Verify(); err != nil {
			t.Errorf("a local config with Credentials-Type=%s was refused: %v", ct, err)
		}
	}
}
