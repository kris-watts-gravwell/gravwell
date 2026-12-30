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
	"errors"
	"reflect"
	"testing"
)

func TestIngesterConfigVariableValues(t *testing.T) {
	tests := []struct {
		name     string
		v        IngesterConfigVariable
		has      bool
		text     string
		request  any
		settable bool
	}{
		{"string", IngesterConfigVariable{Type: IngesterVarString, Value: jsontext.Value(`"a \"b\""`)}, true, `a "b"`, jsontext.Value(`"a \"b\""`), true},
		{"empty string", IngesterConfigVariable{Type: IngesterVarString, Value: jsontext.Value(`""`)}, false, ``, nil, true},
		{"null", IngesterConfigVariable{Type: IngesterVarInt, Value: jsontext.Value(`null`)}, false, ``, nil, true},
		{"absent", IngesterConfigVariable{Type: IngesterVarInt}, false, ``, nil, true},
		{"false is a value", IngesterConfigVariable{Type: IngesterVarBool, Value: jsontext.Value(`false`)}, true, `false`, jsontext.Value(`false`), true},
		{"zero is a value", IngesterConfigVariable{Type: IngesterVarInt, Value: jsontext.Value(`0`)}, true, `0`, jsontext.Value(`0`), true},
		{"list", IngesterConfigVariable{Type: IngesterVarStringList, Value: jsontext.Value(`["a","b"]`)}, true, `a,b`, jsontext.Value(`["a","b"]`), true},
		{"empty list", IngesterConfigVariable{Type: IngesterVarStringList, Value: jsontext.Value(`[]`)}, false, ``, nil, true},
		{"secret set", IngesterConfigVariable{Type: IngesterVarSecret, Set: true}, true, ``, nil, true},
		{"secret unset", IngesterConfigVariable{Type: IngesterVarSecret}, false, ``, nil, true},
		// a secret must never print, even if a server were to send its value
		{"secret with a value", IngesterConfigVariable{Type: IngesterVarSecret, Set: true, Value: jsontext.Value(`"hunter2"`)}, true, ``, nil, true},
		{"struct", IngesterConfigVariable{Type: IngesterVarStruct, Value: jsontext.Value(`[{"Name":"x"}]`)}, true, `[{"Name":"x"}]`, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.v.HasValue(); got != tt.has {
				t.Errorf("HasValue = %v, want %v", got, tt.has)
			}
			if got := tt.v.ValueString(); got != tt.text {
				t.Errorf("ValueString = %q, want %q", got, tt.text)
			}
			if got := tt.v.RequestValue(); !reflect.DeepEqual(got, tt.request) {
				t.Errorf("RequestValue = %#v, want %#v", got, tt.request)
			}
			if got := tt.v.Configurable(); got != tt.settable {
				t.Errorf("Configurable = %v, want %v", got, tt.settable)
			}
		})
	}
}

func TestParseIngesterVariableValue(t *testing.T) {
	tests := []struct {
		typ, text string
		want      any
		bad       bool
	}{
		{IngesterVarBool, "true", true, false},
		{IngesterVarBool, " false ", false, false},
		{IngesterVarBool, "yes", nil, true},
		{IngesterVarInt, "-12", int64(-12), false},
		{IngesterVarInt, "1.5", nil, true},
		{IngesterVarUint, "9007199254740993", uint64(9007199254740993), false},
		{IngesterVarUint, "-1", nil, true},
		{IngesterVarFloat, "1.5", 1.5, false},
		{IngesterVarFloat, "x", nil, true},
		{IngesterVarString, " kept as typed ", " kept as typed ", false},
		{IngesterVarSecret, "s3cr3t,with,commas", "s3cr3t,with,commas", false},
		{IngesterVarUUID, "5f1d9e4c-2b1a-4c1e-9d3e-7a2b8c9d0e1f", "5f1d9e4c-2b1a-4c1e-9d3e-7a2b8c9d0e1f", false},
		{IngesterVarStringList, "a, b,,c", []string{"a", "b", "c"}, false},
		{IngesterVarStringList, "", []string{}, false},
		{IngesterVarStruct, "x", nil, true},
		{IngesterVarStructList, "x", nil, true},
		{"a-type-added-later", "x", "x", false},
	}
	for _, tt := range tests {
		got, err := ParseIngesterVariableValue(tt.typ, tt.text)
		if (err != nil) != tt.bad {
			t.Errorf("%s %q: err = %v, want an error: %v", tt.typ, tt.text, err, tt.bad)
			continue
		}
		if !tt.bad && !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s %q = %#v, want %#v", tt.typ, tt.text, got, tt.want)
		}
	}
	if _, err := ParseIngesterVariableValue(IngesterVarStruct, "x"); !errors.Is(err, ErrIngesterVariableNotConfigurable) {
		t.Errorf("struct: %v", err)
	}
}

func TestIngesterRunnerAssignmentPatchIsZero(t *testing.T) {
	var p IngesterRunnerAssignmentPatch
	if !p.IsZero() {
		t.Fatal("an unset patch isn't zero")
	}
	p.Pool.Set("")
	if p.IsZero() {
		t.Fatal("a patch that clears the pool is zero, so it would not be sent")
	}
}
