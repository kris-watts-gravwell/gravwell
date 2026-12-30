package msgraph

import (
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/configtest"
)

func TestConfig_Verify_IngesterUUID(t *testing.T) {
	validUUID := "550e8400-e29b-41d4-a716-446655440000"
	defaultFallback := "d3667414-e373-4692-a1e2-3a18147e5aa6"

	tests := []struct {
		name         string
		ingesterUUID string
		wantErr      bool
		wantUUID     string
	}{
		{
			name:         "empty Ingester-UUID gets fallback",
			ingesterUUID: "",
			wantErr:      false,
			wantUUID:     defaultFallback,
		},
		{
			name:         "invalid UUID returns error",
			ingesterUUID: "not-a-uuid",
			wantErr:      true,
			wantUUID:     "not-a-uuid",
		},
		{
			name:         "valid UUID is preserved",
			ingesterUUID: validUUID,
			wantErr:      false,
			wantUUID:     validUUID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{
				Tenant_ID:     "t",
				Client_ID:     "c",
				Client_Secret: "s",
				Content_Type:  []ContentType{ContentAlerts},
				Ingester_UUID: tt.ingesterUUID,
			}
			err := cfg.Verify()
			if (err != nil) != tt.wantErr {
				t.Errorf("Verify() error = %v, wantErr %v", err, tt.wantErr)
			}
			if cfg.Ingester_UUID != tt.wantUUID {
				t.Errorf("Ingester_UUID = %q, want %q", cfg.Ingester_UUID, tt.wantUUID)
			}
		})
	}
}

func TestConfig_Verify_AggregatesErrors(t *testing.T) {
	cfg := Config{
		Tenant_ID:     "",
		Client_ID:     "c",
		Client_Secret: "s",
		Content_Type:  []ContentType{ContentAlerts},
		Ingester_UUID: "not-a-uuid",
	}
	err := cfg.Verify()
	if err == nil {
		t.Fatal("expected multiple errors, got nil")
	}
	if cfg.Ingester_UUID != "not-a-uuid" {
		t.Error("Ingester-UUID should not change on error")
	}
}

func TestConfigEqual(t *testing.T) {
	configtest.CheckEqual(t, Config{
		Ingester_UUID:       defaultIngesterUUIDStr,
		Tenant_ID:           "tenant",
		Client_ID:           "id",
		Client_Secret:       "secret",
		Content_Type:        []ContentType{ContentAlerts},
		Tag_Prefix:          "msgraph",
		Lookback:            defaultLookbackHours,
		Requests_Per_Minute: defaultRequestsPerMin,
		Request_Interval:    defaultRequestIntervalSeconds,
		Graph_Host:          defaultGraphHost,
		Auth_Host:           defaultAuthHost,
	})
}

// TestVerifyRemote covers where a configuration from a webserver may send the tenant's
// client secret: Microsoft's own endpoints, in any of its national clouds, and nowhere
// else.  A config file on the ingester is not held to it.
func TestVerifyRemote(t *testing.T) {
	base := func(graph, auth string) *Config {
		return &Config{Tenant_ID: "t", Client_ID: "c", Client_Secret: "s", Content_Type: []ContentType{ContentAlerts},
			Graph_Host: graph, Auth_Host: auth}
	}
	for _, tc := range []struct {
		name        string
		graph, auth string
		ok          bool
	}{
		{"defaults", "", "", true},
		{"global", "https://graph.microsoft.com", "https://login.microsoftonline.com", true},
		{"US Government L4", "https://graph.microsoft.us", "https://login.microsoftonline.us", true},
		{"US Government L5", "https://dod-graph.microsoft.us", "https://login.microsoftonline.us", true},
		{"China", "https://microsoftgraph.chinacloudapi.cn", "https://login.partner.microsoftonline.cn", true},
		{"China, the other login host", "https://microsoftgraph.chinacloudapi.cn", "https://login.chinacloudapi.cn", true},

		{"another auth host", "", "https://login.microsoftonline.com.evil.example", false},
		{"auth host as userinfo", "", "https://login.microsoftonline.com@evil.example", false},
		{"auth over http", "", "http://login.microsoftonline.com", false},
		{"auth with a path", "", "https://login.microsoftonline.com/elsewhere", false},
		{"another graph host", "https://graph.evil.example", "", false},
		{"a different Microsoft host for graph", "https://example.microsoft.com", "", false},
		{"a test double", "http://127.0.0.1:8080", "http://127.0.0.1:8080", false},
	} {
		c := base(tc.graph, tc.auth)
		if err := c.Verify(); err != nil {
			t.Errorf("%s: Verify refused a configuration a file may hold: %v", tc.name, err)
			continue
		}
		if err := c.VerifyRemote(); (err == nil) != tc.ok {
			t.Errorf("%s: VerifyRemote = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
