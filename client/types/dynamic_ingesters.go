/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package types

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Types of an IngesterConfigVariable.
const (
	IngesterVarBool       = `bool`
	IngesterVarInt        = `int`
	IngesterVarUint       = `uint`
	IngesterVarFloat      = `float`
	IngesterVarString     = `string`
	IngesterVarSecret     = `secret`
	IngesterVarUUID       = `uuid`
	IngesterVarStringList = `[]string`
	IngesterVarStruct     = `struct`
	IngesterVarStructList = `[]struct`
)

// ErrIngesterVariableNotConfigurable is returned for a struct variable, which is described but can't be given a value.
var ErrIngesterVariableNotConfigurable = errors.New("struct variables can't be configured")

// Metadata keys that fill a secret variable from a stored secret.
// See IngesterRunnerRequestVariable.
const (
	IngesterVarSecretID      = `secret_id`
	IngesterVarSecretEnabled = `secret_enabled`
	IngesterVarSecretName    = `secret_name`
	IngesterVarSecretUser    = `secret_user`
)

// IngesterCredential is a named credential that dynamic ingesters connect with:
// a key and a certificate signed by the ingester CA.
// Any number of ingesters can share one, and an ingester receives only the runners bound to the credential it connected with.
type IngesterCredential struct {
	ID   string
	Name string
	// Fingerprint is the SHA-256 of the credential's current certificate, as lowercase hex.
	Fingerprint string
	CreatedAt   time.Time
	// IssuedAt is when the current key and certificate were generated: at creation or the last regeneration.
	IssuedAt time.Time
	// RevokedAt is the zero time if the credential isn't revoked.
	RevokedAt time.Time
}

// Revoked reports whether the credential is revoked.
func (c IngesterCredential) Revoked() bool {
	return !c.RevokedAt.IsZero()
}

// IngesterCredentialWithSecret is a credential with its newly generated file.
// Only create and regenerate return it: Gravwell doesn't keep the private key.
type IngesterCredentialWithSecret struct {
	IngesterCredential
	// Value is the credential file, as PEM text: the private key, the certificate and the ingester CA's certificate.
	Value string
}

// IngesterCredentialCreate is the request to create a credential.
type IngesterCredentialCreate struct {
	Name string
}

// IngesterCredentialPatch is the request to change a credential. Only the fields that are set change.
type IngesterCredentialPatch struct {
	Name Optional[string] `json:",omitzero"`
}

// IngesterCredentialListResponse is one page of credentials.
type IngesterCredentialListResponse = ListResponse[IngesterCredential]

// IngesterCA is the certificate authority that signs every ingester credential.
type IngesterCA struct {
	Algorithm string
	// Certificate is the CA certificate, PEM-encoded.
	Certificate string
	// Fingerprint is the SHA-256 of the CA certificate, as lowercase hex.
	Fingerprint string
}

// DynamicIngester is an ingester that has connected for dynamic configuration, identified by its UUID.
// What it stated and registered is kept for each credential it connected with, in Registrations.
// Connected, LastSeen and Tasked sum up the registrations.
type DynamicIngester struct {
	UUID          string
	Connected     bool
	LastSeen      time.Time
	Tasked        int
	Pools         []string
	Registrations []DynamicIngesterRegistration
}

// DynamicIngesterRegistration is what one ingester stated and registered with one credential.
type DynamicIngesterRegistration struct {
	CredentialID string
	Class        string
	Kinds        []string
	Connected    bool
	LastSeen     time.Time
	Tasked       int
	// PluginReport is what the ingester says about delivered plugins.
	// It is nil if the ingester doesn't take them, which only its own configuration can turn on.
	PluginReport *IngesterPluginReport
}

// DynamicIngesterListResponse is one page of dynamic ingesters.
type DynamicIngesterListResponse = ListResponse[DynamicIngester]

// DynamicIngesterPools is the set of pools one ingester belongs to.
type DynamicIngesterPools struct {
	Pools []string
}

// IngesterPool is an ingester pool with at least one member.
type IngesterPool struct {
	Name string
}

// IngesterPoolListResponse is one page of pools.
type IngesterPoolListResponse = ListResponse[IngesterPool]

// IngesterClass is a class that an ingester declared when it connected.
type IngesterClass struct {
	Name string
}

// IngesterClassListResponse is one page of classes.
type IngesterClassListResponse = ListResponse[IngesterClass]

// IngesterConfigCondition makes a variable required only while another variable holds one of a set of values.
type IngesterConfigCondition struct {
	Field  string
	Values []string
}

// IngesterConfigVariable is one configurable member of an ingester kind or of a runner.
// Type decides what holds the value: a secret has Set, and every other type has Value.
type IngesterConfigVariable struct {
	Name        string
	Type        string
	Description string
	// Enum lists every value the variable accepts. It is empty if the variable accepts any value of its type.
	Enum     []string
	Required bool
	// RequiredNow is true if the variable must have a value given the other values of the configuration.
	RequiredNow  bool
	RequiredWhen *IngesterConfigCondition
	Metadata     map[string]string
	// Value is the configured value as the API sent it: a boolean, a number, a string or a list of strings,
	// or null when nothing is configured. A struct variable holds the descriptions of its members.
	// It is absent on a secret.
	Value jsontext.Value `json:",omitzero"`
	// Set is true if a value is stored for a secret. It is false on every other type.
	Set bool `json:",omitzero"`
}

// Configurable reports whether a runner can give the variable a value.
// Struct variables are described but can't be configured.
func (v IngesterConfigVariable) Configurable() bool {
	return v.Type != IngesterVarStruct && v.Type != IngesterVarStructList
}

// HasValue reports whether the variable holds a value: a stored secret, or a Value that isn't null, "" or [].
func (v IngesterConfigVariable) HasValue() bool {
	if v.Type == IngesterVarSecret {
		return v.Set
	}
	switch strings.TrimSpace(string(v.Value)) {
	case ``, `null`, `""`, `[]`:
		return false
	}
	return true
}

// ValueString returns the value as text for display: a string without its quotes, a list joined by commas,
// and anything else as its JSON. It returns "" if the variable has no value, and never a secret.
func (v IngesterConfigVariable) ValueString() string {
	if v.Type == IngesterVarSecret || !v.HasValue() {
		return ``
	}
	switch v.Value.Kind() {
	case '"':
		var s string
		if err := json.Unmarshal(v.Value, &s); err == nil {
			return s
		}
	case '[':
		var l []string
		if err := json.Unmarshal(v.Value, &l); err == nil {
			return strings.Join(l, `,`)
		}
	}
	return string(v.Value)
}

// RequestValue returns the value in the form a request takes it, for sending a runner's value back unchanged.
// It returns nil if the variable has no value or is a secret, whose value the API never returns.
func (v IngesterConfigVariable) RequestValue() any {
	if v.Type == IngesterVarSecret || !v.HasValue() || !v.Configurable() {
		return nil
	}
	return v.Value
}

// ParseIngesterVariableValue converts text, as typed by a person, to the value a variable of the given type takes
// in a request. A []string is split on commas. It doesn't check Enum: the API does.
func ParseIngesterVariableValue(typ, text string) (any, error) {
	switch typ {
	case IngesterVarBool:
		return strconv.ParseBool(strings.TrimSpace(text))
	case IngesterVarInt:
		return strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	case IngesterVarUint:
		return strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	case IngesterVarFloat:
		return strconv.ParseFloat(strings.TrimSpace(text), 64)
	case IngesterVarStringList:
		l := []string{}
		for s := range strings.SplitSeq(text, `,`) {
			if s = strings.TrimSpace(s); s != `` {
				l = append(l, s)
			}
		}
		return l, nil
	case IngesterVarStruct, IngesterVarStructList:
		return nil, ErrIngesterVariableNotConfigurable
	}
	// string, secret, uuid, and any type added later: sent as text
	return text, nil
}

// IngesterKindDocLink is a documentation link that an ingester plugin ships.
type IngesterKindDocLink struct {
	Name string
	Link string
}

// IngesterKindMetadata is how an ingester plugin describes itself.
// The plugin's author writes all of it, so treat it as untrusted input.
type IngesterKindMetadata struct {
	Description   string
	Version       string
	Icon          string
	Documentation []IngesterKindDocLink
}

// IngesterKind is a type of configuration as the ingesters on one credential registered it.
// It is the prototype that a runner bound to that credential is built from.
// Ingesters on another credential that registered the same kind have an IngesterKind of their own.
type IngesterKind struct {
	Kind string
	// CredentialID is the credential the kind was registered with.
	CredentialID string
	Singleton    bool
	Metadata     IngesterKindMetadata
	Variables    []IngesterConfigVariable
	// Plugin is the delivered plugin version that describes the kind on this credential.
	// It is nil if a plugin compiled into the ingester describes it.
	Plugin *IngesterKindPlugin
}

// IngesterKindPlugin names the delivered plugin version that a kind comes from.
type IngesterKindPlugin struct {
	PluginID string
	Version  string
	Digest   string
}

// IngesterKindListResponse is one page of kinds.
type IngesterKindListResponse = ListResponse[IngesterKind]

// IngesterRunnerAssignment narrows which ingesters receive a runner. A filter that is empty doesn't filter.
type IngesterRunnerAssignment struct {
	Classes []string
	Pool    string
	UUIDs   []string
}

// IngesterRunnerStatus is one ingester's standing with one runner, under one credential.
type IngesterRunnerStatus struct {
	Ingester     string
	CredentialID string
	Class        string
	Connected    bool
	Reported     bool
	// Error is why the ingester couldn't load the runner, in the plugin's own words.
	Error   string
	Since   time.Time
	Updated time.Time
}

// IngesterRunner is one saved configuration of an ingester kind,
// with where it is meant to run and what each ingester says about it.
type IngesterRunner struct {
	ID   string
	Name string
	Kind string
	// CredentialID is "" if the runner isn't bound to a credential, which leaves it reaching no ingester.
	CredentialID string
	Singleton    bool
	// Running is true if a tasked ingester is connected and last reported that it loaded the runner.
	Running bool
	// Orphaned is true if an ingester reports on the runner but Gravwell holds no definition for it.
	Orphaned bool
	// Fault is why Gravwell is holding the runner at its last good configuration. It is "" if it isn't.
	Fault     string
	Version   int64
	UpdatedAt time.Time
	Assigned  IngesterRunnerAssignment
	Tasked    []string
	Statuses  []IngesterRunnerStatus
	Variables []IngesterConfigVariable
}

// IngesterRunnerListResponse is one page of runners.
type IngesterRunnerListResponse = ListResponse[IngesterRunner]

// IngesterRunnerRequestVariable is the value a runner sets for one variable of its kind.
type IngesterRunnerRequestVariable struct {
	Name string
	// Value is a bool, a number, a string or a []string. If nil it is left out of the request:
	// a secret then keeps its stored value, and any other variable has no value.
	Value any `json:",omitzero"`
	// Metadata is left out of the request if nil, which keeps the stored notes. An empty map clears them.
	Metadata map[string]string `json:",omitzero"`
}

// IngesterRunnerCreate is the request to create a runner.
type IngesterRunnerCreate struct {
	Name         string
	Kind         string
	CredentialID string
	Variables    []IngesterRunnerRequestVariable `json:",omitzero"`
	Assigned     *IngesterRunnerAssignment       `json:",omitzero"`
}

// IngesterRunnerAssignmentPatch changes which ingesters receive a runner. Only the fields that are set change.
type IngesterRunnerAssignmentPatch struct {
	Classes Optional[[]string] `json:",omitzero"`
	Pool    Optional[string]   `json:",omitzero"`
	UUIDs   Optional[[]string] `json:",omitzero"`
}

// IsZero reports whether the patch changes nothing, so that it is left out of a request.
func (p IngesterRunnerAssignmentPatch) IsZero() bool {
	return !p.Classes.IsSet() && !p.Pool.IsSet() && !p.UUIDs.IsSet()
}

// IngesterRunnerPatch is the request to change a runner. Only the fields that are set change.
type IngesterRunnerPatch struct {
	Name Optional[string] `json:",omitzero"`
	// CredentialID binds the runner to another credential. Set it to nil to unbind the runner.
	CredentialID Optional[*string] `json:",omitzero"`
	// Variables, if set, replaces every value the runner sets.
	Variables Optional[[]IngesterRunnerRequestVariable] `json:",omitzero"`
	Assigned  IngesterRunnerAssignmentPatch             `json:",omitzero"`
	// Version makes the update conditional: it is refused unless the runner is still at this version.
	// 0 applies the update to whatever is stored.
	Version int64 `json:",omitzero"`
}
