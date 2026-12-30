/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client/types"
)

// logSpy is an object log that keeps everything it is handed, written out the way the file logs write it.
type logSpy struct {
	seen []string
}

func (l *logSpy) Log(id, method string, obj any) error {
	b, err := json.MarshalIndent(obj, "", "\t")
	if err != nil {
		return err
	}
	l.seen = append(l.seen, fmt.Sprintf("%s %s:\n%s", id, method, b))
	return nil
}

func (l *logSpy) Close() error { return nil }

func (l *logSpy) holds(s string) bool {
	return slices.ContainsFunc(l.seen, func(line string) bool { return strings.Contains(line, s) })
}

// newSpied returns a recorder, a client on it, and the object log that client was built with.
// The log is given to NewOpts, as gwcli gives its own, so the tests see what a real log would.
func newSpied(t *testing.T) (*recorder, *Client, *logSpy) {
	t.Helper()
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	r := &recorder{t: t}
	srv := &http.Server{Handler: r}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	spy := &logSpy{}
	c, err := NewOpts(Opts{Server: l.Addr().String(), ObjLogger: spy})
	if err != nil {
		t.Fatal(err)
	}
	c.state = STATE_AUTHED
	return r, c, spy
}

// secretCase is one client call that sends or returns a secret.
type secretCase struct {
	name    string
	covers  []reflect.Type    // the secretMembers types the call depends on
	answers map[string]string // what the API answers, by "METHOD path"
	do      func(c *Client) (got any, err error)
	sent    []string // secrets that must reach the API
	got     []string // secrets that must reach the caller
	banned  []string // other forms a secret would take in the log
	logged  []string // what the log must still hold
}

const (
	pw    = "pw-SECRET-hunter2"
	oldPw = "pw-SECRET-previous"
	code  = "code-SECRET-493817"
	jwt   = "jwt-SECRET-eyJhbGciOi"
	value = "value-SECRET-9f3c"
	rc1   = "rc-SECRET-one"
	rc2   = "rc-SECRET-two"
)

func typeOf[T any]() []reflect.Type { return []reflect.Type{reflect.TypeFor[T]()} }

func secretCases() []secretCase {
	mfa := typeOf[types.MFAAuthRequest]()
	runnerVars := []types.IngesterRunnerRequestVariable{{Name: "ApiToken", Value: value}}
	var runnerPatch types.IngesterRunnerPatch
	runnerPatch.Variables.Set(runnerVars)
	credential := credentialJSON(`null`, `"-----BEGIN PRIVATE KEY-----\nMIIP\n-----END PRIVATE KEY-----\n"`)

	return []secretCase{
		{
			name:    "CreateToken",
			covers:  typeOf[types.TokenFull](),
			answers: map[string]string{"POST /api/tokens": `{"ID":"t1","Name":"ci-token","Value":"` + value + `"}`},
			do: func(c *Client) (any, error) {
				return c.CreateToken(types.Token{CommonFields: types.CommonFields{Name: "ci-token"}})
			},
			got:    []string{value},
			logged: []string{"/api/tokens", "ci-token", withheld},
		},
		{
			name:    "RegenerateToken",
			covers:  typeOf[types.TokenFull](),
			answers: map[string]string{"POST /api/tokens/t1/regenerate": `{"ID":"t1","Name":"ci-token","Value":"` + value + `"}`},
			do:      func(c *Client) (any, error) { return c.RegenerateToken("t1", types.TokenRegeneration{}) },
			got:     []string{value},
			logged:  []string{"/api/tokens/t1/regenerate", "ci-token", withheld},
		},
		{
			name:    "CreateSecret",
			covers:  typeOf[types.SecretCreate](),
			answers: map[string]string{"POST /api/secrets": `{"ID":"s1","Name":"db-password"}`},
			do: func(c *Client) (any, error) {
				return c.CreateSecret(types.SecretCreate{CommonFields: types.CommonFields{Name: "db-password"}, Value: value})
			},
			sent:   []string{value},
			logged: []string{"WEB REQ POST /api/secrets", "db-password", withheld},
		},
		{
			name:    "UpdateSecretValue",
			covers:  typeOf[types.SecretValuePatch](),
			answers: map[string]string{"PUT /api/secrets/s1/value": `{"ID":"s1","Name":"db-password"}`},
			do:      func(c *Client) (any, error) { return c.UpdateSecretValue("s1", value) },
			sent:    []string{value},
			logged:  []string{"WEB REQ PUT /api/secrets/s1/value", "db-password", withheld},
		},
		{
			name:    "GetSecretFull",
			covers:  typeOf[types.SecretFull](),
			answers: map[string]string{"GET /api/secrets/s1/full": `{"ID":"s1","Name":"db-password","Value":"` + value + `"}`},
			do:      func(c *Client) (any, error) { return c.GetSecretFull("s1") },
			got:     []string{value},
			logged:  []string{"/api/secrets/s1/full", "db-password", withheld},
		},
		{
			name:    "CreateUser",
			covers:  typeOf[types.AddUser](),
			answers: map[string]string{"POST /api/users": `{"ID":7,"Username":"bob"}`},
			do: func(c *Client) (any, error) {
				return c.CreateUser(types.AddUser{Username: "bob", Password: pw, Name: "Bob", Email: "bob@example.com"})
			},
			sent:   []string{pw},
			logged: []string{"WEB REQ POST /api/users", "bob@example.com", withheld},
		},
		{
			name:    "AdminChangePass",
			covers:  typeOf[types.ChangePassword](),
			answers: map[string]string{"PUT /api/users/7/password": `{}`},
			do:      func(c *Client) (any, error) { return nil, c.AdminChangePass(7, pw) },
			sent:    []string{pw},
			logged:  []string{"WEB REQ PUT /api/users/7/password", withheld},
		},
		{
			name:    "UserChangePass",
			covers:  typeOf[types.ChangePassword](),
			answers: map[string]string{"PUT /api/users/7/password": `{}`},
			do:      func(c *Client) (any, error) { return nil, c.UserChangePass(7, oldPw, pw) },
			sent:    []string{oldPw, pw},
			logged:  []string{"WEB REQ PUT /api/users/7/password", withheld},
		},
		{
			name:    "SetMailConfig",
			covers:  typeOf[types.UserMailConfig](),
			answers: map[string]string{"PUT /api/self/mail-configuration": `{}`},
			do: func(c *Client) (any, error) {
				return nil, c.SetMailConfig("mailer", pw, "smtp.example.com", 587, true, false)
			},
			sent:   []string{pw},
			logged: []string{"WEB REQ PUT /api/self/mail-configuration", "smtp.example.com", "mailer", withheld},
		},
		{
			name:    "SendPrebuiltMail",
			covers:  typeOf[types.UserMail](),
			answers: map[string]string{"POST /api/mail": `{}`},
			do: func(c *Client) (any, error) {
				return nil, c.SendPrebuiltMail(types.UserMail{
					From: "soc@example.com", To: []string{"oncall@example.com"}, Subject: "alert", Body: "hello",
					Config: &types.UserMailConfig{Server: "smtp.example.com", Port: 587, Username: "mailer", Password: pw},
				})
			},
			sent:   []string{pw},
			logged: []string{"WEB REQ POST /api/mail", "oncall@example.com", "smtp.example.com", withheld},
		},
		{
			name:   "GetTOTPSetupEx",
			covers: append(typeOf[types.MFATOTPSetupResponse](), mfa...),
			answers: map[string]string{"POST /api/mfa/totp/setup": `{"QRCode":"UVItU0VDUkVU","Seed":"seed-SECRET-JBSWY3DP",` +
				`"URL":"otpauth://totp/Gravwell:bob?secret=url-SECRET-JBSWY3DP"}`},
			do: func(c *Client) (any, error) {
				r, err := c.GetTOTPSetupEx("bob", pw, types.AUTH_TYPE_TOTP, code)
				return fmt.Sprintf("%s %s %s", r.QRCode, r.Seed, r.URL), err
			},
			sent:   []string{pw, code},
			got:    []string{"QR-SECRET", "seed-SECRET-JBSWY3DP", "url-SECRET-JBSWY3DP"},
			banned: []string{"UVItU0VDUkVU", "otpauth"}, // the QR code as the log would encode it
			logged: []string{"WEB REQ POST /api/mfa/totp/setup", "bob", withheld},
		},
		{
			name:   "InstallTOTPSetup",
			covers: append(typeOf[types.MFATOTPInstallResponse](), mfa...),
			answers: map[string]string{"PUT /api/mfa/totp/setup": `{"LoginStatus":true,"JWT":"` + jwt + `",` +
				`"RecoveryCodes":["` + rc1 + `","` + rc2 + `"]}`},
			do:     func(c *Client) (any, error) { return c.InstallTOTPSetup("bob", pw, code) },
			sent:   []string{pw, code},
			got:    []string{jwt, rc1, rc2},
			logged: []string{"WEB REQ PUT /api/mfa/totp/setup", "bob", "LoginStatus", withheld},
		},
		{
			name:    "ClearTOTP",
			covers:  mfa,
			answers: map[string]string{"POST /api/mfa/totp/clear": `{}`},
			do:      func(c *Client) (any, error) { return nil, c.ClearTOTP("bob", pw, types.AUTH_TYPE_TOTP, code) },
			sent:    []string{pw, code},
			logged:  []string{"WEB REQ POST /api/mfa/totp/clear", "bob", withheld},
		},
		{
			name:    "ClearMFA",
			covers:  mfa,
			answers: map[string]string{"POST /api/mfa/clear": `{}`},
			do:      func(c *Client) (any, error) { return nil, c.ClearMFA("bob", pw, types.AUTH_TYPE_RECOVERY, rc1) },
			sent:    []string{pw, rc1},
			logged:  []string{"WEB REQ POST /api/mfa/clear", "bob", withheld},
		},
		{
			name:   "GenerateRecoveryCodes",
			covers: append(typeOf[recoveryCodesResponse](), mfa...),
			answers: map[string]string{"POST /api/mfa/recovery-codes": `{"Enabled":true,"Codes":["` + rc1 + `","` + rc2 + `"],` +
				`"Remaining":2,"Generated":"2026-12-01T00:00:00Z"}`},
			do: func(c *Client) (any, error) {
				return c.GenerateRecoveryCodes("bob", pw, types.AUTH_TYPE_TOTP, code)
			},
			sent:   []string{pw, code},
			got:    []string{rc1, rc2},
			logged: []string{"WEB REQ POST /api/mfa/recovery-codes", "Remaining", withheld},
		},
		{
			name:   "Impersonate",
			covers: typeOf[types.LoginResponse](),
			answers: map[string]string{
				"GET /api/users/7/su": `{"LoginStatus":true,"JWT":"` + jwt + `"}`,
				"GET /api/self":       `{"ID":7,"Username":"bob"}`,
			},
			do: func(c *Client) (any, error) {
				nc, err := c.Impersonate(7)
				if err != nil {
					return nil, err
				}
				return nc.ExportLoginToken()
			},
			got:    []string{jwt},
			logged: []string{"/api/users/7/su", "LoginStatus", withheld},
		},
		{
			name:   "Sessions",
			covers: typeOf[types.UserSessions](),
			answers: map[string]string{"GET /api/users/7/sessions": `{"UID":7,"User":"bob","Sessions":[` +
				`{"ID":1,"JWT":"` + jwt + `","UID":7,"Origin":"192.0.2.10","LastHit":"2026-12-01T00:00:00Z"},` +
				`{"ID":2,"JWT":"` + jwt + `-two","UID":7,"Origin":"192.0.2.11","LastHit":"2026-12-01T00:00:00Z"}]}`},
			do:     func(c *Client) (any, error) { return c.Sessions(7) },
			got:    []string{jwt, jwt + "-two"},
			logged: []string{"/api/users/7/sessions", "192.0.2.10", "192.0.2.11", withheld},
		},
		{
			name:    "CreateIngesterCredential",
			covers:  typeOf[types.IngesterCredentialWithSecret](),
			answers: map[string]string{"POST /api/ingester-credentials": credential},
			do:      func(c *Client) (any, error) { return c.CreateIngesterCredential("edge-hosts") },
			got:     []string{testPEM},
			banned:  []string{"PRIVATE KEY", "MIIP"},
			logged:  []string{"/api/ingester-credentials", "edge-hosts", withheld},
		},
		{
			name:    "RegenerateIngesterCredential",
			covers:  typeOf[types.IngesterCredentialWithSecret](),
			answers: map[string]string{"POST /api/ingester-credentials/" + testCred + "/regenerate": credential},
			do:      func(c *Client) (any, error) { return c.RegenerateIngesterCredential(testCred) },
			got:     []string{testPEM},
			banned:  []string{"PRIVATE KEY", "MIIP"},
			logged:  []string{"/api/ingester-credentials/" + testCred + "/regenerate", "edge-hosts", withheld},
		},
		{
			name:    "CreateIngesterRunner",
			covers:  typeOf[types.IngesterRunnerCreate](),
			answers: map[string]string{"POST /api/ingester-runners": `{"ID":"` + testRunner + `","Name":"okta-prod"}`},
			do: func(c *Client) (any, error) {
				return c.CreateIngesterRunner(types.IngesterRunnerCreate{
					Name: "okta-prod", Kind: "Okta", CredentialID: testCred, Variables: runnerVars})
			},
			sent:   []string{value},
			logged: []string{"WEB REQ POST /api/ingester-runners", "okta-prod", "ApiToken", withheld},
		},
		{
			name:    "UpdateIngesterRunner",
			covers:  typeOf[types.IngesterRunnerPatch](),
			answers: map[string]string{"PATCH /api/ingester-runners/" + testRunner: `{"ID":"` + testRunner + `","Name":"okta-prod"}`},
			do:      func(c *Client) (any, error) { return c.UpdateIngesterRunner(testRunner, runnerPatch) },
			sent:    []string{value},
			logged:  []string{"WEB REQ PATCH /api/ingester-runners/" + testRunner, "okta-prod", "ApiToken", withheld},
		},
	}
}

// TestSecretsStayOutOfTheObjectLog runs every call that sends or returns a secret.
// The secret must reach the API or the caller, the call must still be logged, and the secret must not be in the log.
func TestSecretsStayOutOfTheObjectLog(t *testing.T) {
	for _, tc := range secretCases() {
		t.Run(tc.name, func(t *testing.T) {
			r, c, spy := newSpied(t)
			for route, answer := range tc.answers {
				method, path, _ := strings.Cut(route, " ")
				r.on(method, path, answer)
			}
			got, err := tc.do(c)
			if err != nil {
				t.Fatal(err)
			}

			for _, s := range tc.sent {
				if !slices.ContainsFunc(r.calls, func(c call) bool { return strings.Contains(c.body, s) }) {
					t.Errorf("%q did not reach the API: %v", s, r.calls)
				}
			}
			handed := fmt.Sprintf("%+v", got)
			for _, s := range tc.got {
				if !strings.Contains(handed, s) {
					t.Errorf("%q did not reach the caller: %s", s, handed)
				}
			}
			for _, s := range tc.logged {
				if !spy.holds(s) {
					t.Errorf("the log lost %q:\n%s", s, strings.Join(spy.seen, "\n"))
				}
			}
			for _, s := range slices.Concat(tc.sent, tc.got, tc.banned) {
				// a secret with a line break is escaped in the log, so look for each of its lines
				for _, part := range strings.Split(strings.TrimSpace(s), "\n") {
					if spy.holds(part) {
						t.Errorf("%q reached the object log:\n%s", part, strings.Join(spy.seen, "\n"))
					}
				}
			}
		})
	}
}

// TestEverySecretTypeHasACase fails when a type is added to secretMembers without a call that proves it works.
func TestEverySecretTypeHasACase(t *testing.T) {
	covered := map[reflect.Type]bool{
		reflect.TypeFor[types.Session](): true, // no call returns it bare; TestRedact covers it
	}
	for _, tc := range secretCases() {
		for _, typ := range tc.covers {
			if _, ok := secretMembers[typ]; !ok {
				t.Errorf("%s covers %v, which is not in secretMembers", tc.name, typ)
			}
			covered[typ] = true
		}
	}
	for typ := range secretMembers {
		if !covered[typ] {
			t.Errorf("%v is in secretMembers and no case in secretCases covers it", typ)
		}
	}
}

// A request that holds no secret is logged as it always was.
func TestOrdinaryBodiesAreStillLogged(t *testing.T) {
	r, c, spy := newSpied(t)
	r.on(http.MethodPut, "/api/dynamic-ingesters/"+testIng+"/pools", `{"Pools":["east"]}`)
	if _, err := c.SetDynamicIngesterPools(testIng, []string{"east"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"WEB REQ PUT /api/dynamic-ingesters/" + testIng + "/pools:\n" + `"{\"Pools\":[\"east\"]}"`,
		"WEB RECV /api/dynamic-ingesters/" + testIng + "/pools:\n{\n\t\"Pools\": [\n\t\t\"east\"\n\t]\n}",
	}
	if !slices.Equal(spy.seen, want) {
		t.Fatalf("logged\n%q\nwant\n%q", spy.seen, want)
	}
}

func TestRedact(t *testing.T) {
	asJSON := func(v any) string {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	t.Run("a type with no secret is left alone", func(t *testing.T) {
		for _, v := range []any{nil, "text", 7, types.Secret{}, &types.Token{}, []types.Token{{}}, map[string]any{"Value": "x"}} {
			if red, ok := redact(v); ok || red != nil {
				t.Errorf("redact(%T) = %v, %v", v, red, ok)
			}
		}
	})

	t.Run("a value, a pointer and a slice", func(t *testing.T) {
		tf := types.TokenFull{Value: value}
		tf.Name = "ci-token"
		for _, v := range []any{tf, &tf, []types.TokenFull{tf}, &[]types.TokenFull{tf, tf}, []*types.TokenFull{&tf}} {
			red, ok := redact(v)
			got := asJSON(red)
			if !ok || strings.Contains(got, value) || !strings.Contains(got, withheld) || !strings.Contains(got, "ci-token") {
				t.Errorf("redact(%T) = %s, %v", v, got, ok)
			}
		}
		if tf.Value != value {
			t.Fatalf("redact changed the value it was given: %q", tf.Value)
		}
	})

	t.Run("a nil pointer", func(t *testing.T) {
		red, ok := redact((*types.TokenFull)(nil))
		if !ok || red != nil {
			t.Fatalf("got %v, %v", red, ok)
		}
	})

	t.Run("a bare session", func(t *testing.T) {
		red, ok := redact([]types.Session{{ID: 4, JWT: jwt}})
		got := asJSON(red)
		if !ok || strings.Contains(got, jwt) || !strings.Contains(got, `"ID":4`) {
			t.Fatalf("got %s, %v", got, ok)
		}
	})

	t.Run("a member inside a member", func(t *testing.T) {
		um := types.UserMail{From: "soc@example.com", Config: &types.UserMailConfig{Server: "smtp.example.com", Password: pw}}
		red, ok := redact(um)
		got := asJSON(red)
		if !ok || strings.Contains(got, pw) || !strings.Contains(got, "smtp.example.com") {
			t.Fatalf("got %s, %v", got, ok)
		}
		// with no config there is nothing to withhold, and nothing to trip on
		red, ok = redact(types.UserMail{From: "soc@example.com"})
		if got := asJSON(red); !ok || strings.Contains(got, withheld) || !strings.Contains(got, "soc@example.com") {
			t.Fatalf("got %s, %v", got, ok)
		}
	})

	t.Run("each element of an array", func(t *testing.T) {
		req := types.IngesterRunnerCreate{Name: "r", Variables: []types.IngesterRunnerRequestVariable{
			{Name: "Domain", Value: "example.okta.com"},
			{Name: "ApiToken", Value: value},
			{Name: "Stored", Metadata: map[string]string{types.IngesterVarSecretID: "s1"}},
			{Name: "Batch", Value: 500},
		}}
		red, ok := redact(req)
		got := asJSON(red)
		// only the kind says which variable is a secret, so no value is logged, whatever its type
		for _, s := range []string{value, "example.okta.com", "500"} {
			if strings.Contains(got, s) {
				t.Errorf("%q is in %s", s, got)
			}
		}
		// what the variables are, and where a stored secret comes from, is still there
		for _, s := range []string{"Domain", "ApiToken", "Stored", "Batch", `"secret_id":"s1"`} {
			if !strings.Contains(got, s) {
				t.Errorf("%q is missing from %s", s, got)
			}
		}
		if !ok || strings.Count(got, withheld) != 3 {
			t.Fatalf("want 3 values withheld and the variable with no value left alone: %s, %v", got, ok)
		}
	})

	t.Run("a value that can't be copied is withheld whole", func(t *testing.T) {
		type unmarshalable struct {
			Value string
			C     chan int
		}
		typ := reflect.TypeFor[unmarshalable]()
		secretMembers[typ] = []string{"Value"}
		t.Cleanup(func() { delete(secretMembers, typ) })
		red, ok := redact(unmarshalable{Value: value})
		if !ok || red != withheld {
			t.Fatalf("got %v, %v", red, ok)
		}
	})
}

// The client's log is wrapped when the client is built, so a call that logs a value by hand is covered too.
func TestClientLogIsRedacting(t *testing.T) {
	_, c, spy := newSpied(t)
	c.objLog.Log("WEB RECV", "/somewhere", &types.TokenFull{Value: value})
	c.objLog.Log("WEB RECV", "/somewhere", types.Secret{CommonFields: types.CommonFields{Name: "kept"}})
	if spy.holds(value) || !spy.holds(withheld) || !spy.holds("kept") {
		t.Fatalf("logged %v", spy.seen)
	}

	// with no log given, the client still has one to write to
	c, err := NewOpts(Opts{Server: "localhost:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.objLog.Log("WEB RECV", "/somewhere", types.TokenFull{Value: value}); err != nil {
		t.Fatal(err)
	}
}
