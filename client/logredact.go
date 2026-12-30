/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package client

import (
	"encoding/json/v2"
	"reflect"
	"strings"

	"github.com/gravwell/gravwell/v4/client/objlog"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/utils/jsoncompat"
)

// The object log records what the client sends and receives. It is a file on disk (gwcli keeps one by default),
// so a password, a token or a key must never be written to it.

// withheld takes the place of a secret in the object log.
const withheld = "(withheld: a secret)"

// secretMembers lists every type that carries a secret to or from the API, with the JSON members that hold it.
// A dot steps into a member, and into every element when that member is an array.
//
// A type that is missing here has its secret written to the object log in clear text.
// A new call that sends or returns a secret must add its type, and a case to TestSecretsStayOutOfTheObjectLog.
var secretMembers = map[reflect.Type][]string{
	reflect.TypeFor[types.AddUser]():                      {"Password"},
	reflect.TypeFor[types.ChangePassword]():               {"OrigPass", "NewPass"},
	reflect.TypeFor[types.IngesterCredentialWithSecret](): {"Value"},
	// a runner's variables can be secrets, and only the kind says which
	reflect.TypeFor[types.IngesterRunnerCreate](): {"Variables.Value"},
	reflect.TypeFor[types.IngesterRunnerPatch]():  {"Variables.Value"},
	reflect.TypeFor[types.LoginResponse]():        {"JWT"},
	// a one-time code is short-lived, but a recovery code sent as one is good until it is spent
	reflect.TypeFor[types.MFAAuthRequest]():         {"Pass", "AuthCode"},
	reflect.TypeFor[types.MFATOTPInstallResponse](): {"JWT", "RecoveryCodes"},
	reflect.TypeFor[types.MFATOTPSetupResponse]():   {"QRCode", "Seed", "URL"},
	reflect.TypeFor[recoveryCodesResponse]():        {"Codes"},
	reflect.TypeFor[types.SecretCreate]():           {"Value"},
	reflect.TypeFor[types.SecretFull]():             {"Value"},
	reflect.TypeFor[types.SecretValuePatch]():       {"Value"},
	reflect.TypeFor[types.TokenFull]():              {"Value"},
	reflect.TypeFor[types.UserMail]():               {"Config.Password"},
	reflect.TypeFor[types.UserMailConfig]():         {"Password"},
	// the API lists each session with the JWT that authenticates it
	reflect.TypeFor[types.UserSessions](): {"Sessions.JWT"},
	reflect.TypeFor[types.Session]():      {"JWT"},
}

// redact returns a copy of v that is fit for the object log, when v's type holds a secret.
// The copy is v as JSON, with each secret member replaced by a notice.
// v may be a value of a listed type, a pointer to one or a slice of them.
// The second result is false when v's type holds no secret, and v should be logged as it is.
func redact(v any) (any, bool) {
	if v == nil {
		return nil, false
	}
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	members, ok := secretMembers[t]
	if !ok {
		return nil, false
	}
	// When the copy can't be made the whole value is withheld: better a gap in the log than a secret in it.
	b, err := json.Marshal(v, jsoncompat.Opts)
	if err != nil {
		return withheld, true
	}
	var tree any
	if err := json.Unmarshal(b, &tree); err != nil {
		return withheld, true
	}
	for _, m := range members {
		withhold(tree, strings.Split(m, "."))
	}
	return tree, true
}

// withhold replaces the member at path, in tree and in every element of tree when tree is an array.
// A member that is absent or null stays as it is.
func withhold(tree any, path []string) {
	switch t := tree.(type) {
	case []any:
		for _, e := range t {
			withhold(e, path)
		}
	case map[string]any:
		v, ok := t[path[0]]
		if !ok || v == nil {
			return
		}
		if len(path) == 1 {
			t[path[0]] = withheld
			return
		}
		withhold(v, path[1:])
	}
}

// redactingLog is the object log every Client writes through.
// It passes each value on to the log it wraps, with the secrets taken out of the values that hold one.
type redactingLog struct {
	objlog.ObjLog
}

func (l redactingLog) Log(id, method string, obj any) error {
	if red, ok := redact(obj); ok {
		obj = red
	}
	return l.ObjLog.Log(id, method, obj)
}
