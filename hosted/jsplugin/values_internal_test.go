/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The prelude checks every value before it queues one, so none of these can come from a
// plugin that uses gw.emit.  A plugin is free to take the prelude apart, though, and what
// then arrives has to be turned away by the host on its own account.
func TestMalformedValueSetsAreProtocolErrors(t *testing.T) {
	many := make([]string, maxEntryValues+1)
	for i := range many {
		many[i] = fmt.Sprintf(`["n%d","bool",true]`, i)
	}
	for name, raw := range map[string]string{
		"not a list":            `{"a":1}`,
		"empty":                 `[]`,
		"too many":              `[` + strings.Join(many, ",") + `]`,
		"not a triple":          `[["a","string"]]`,
		"four parts":            `[["a","string","b","c"]]`,
		"no name":               `[["","string","b"]]`,
		"name not text":         `[[5,"string","b"]]`,
		"type not text":         `[["a",5,"b"]]`,
		"unknown type":          `[["a","socket","b"]]`,
		"name twice":            `[["a","string","b"],["a","bool",true]]`,
		"string not text":       `[["a","string",5]]`,
		"bytes not base64":      `[["a","bytes","***"]]`,
		"bool not bool":         `[["a","bool","true"]]`,
		"bool null":             `[["a","bool",null]]`,
		"byte range":            `[["a","byte",256]]`,
		"byte fraction":         `[["a","byte",1.5]]`,
		"byte null":             `[["a","byte",null]]`,
		"int8 range":            `[["a","int8",-129]]`,
		"int16 range":           `[["a","int16",32768]]`,
		"uint16 negative":       `[["a","uint16",-1]]`,
		"int32 range":           `[["a","int32",2147483648]]`,
		"uint32 range":          `[["a","uint32",4294967296]]`,
		"int64 fraction":        `[["a","int64",1.5]]`,
		"int64 range":           `[["a","int64","9223372036854775808"]]`,
		"int64 exponent":        `[["a","int64",1e3]]`,
		"int64 null":            `[["a","int64",null]]`,
		"uint64 negative":       `[["a","uint64",-1]]`,
		"uint64 range":          `[["a","uint64","18446744073709551616"]]`,
		"float text":            `[["a","float64","1.5"]]`,
		"float null":            `[["a","float64",null]]`,
		"ip not text":           `[["a","ip",5]]`,
		"mac not text":          `[["a","mac",5]]`,
		"timestamp bool":        `[["a","timestamp",true]]`,
		"duration range":        `[["a","duration",1e16]]`,
		"duration not a number": `[["a","duration","5"]]`,
	} {
		set, err := decodeValueSet(json.RawMessage(raw))
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: got %v and %+v, want a protocol error", name, err, set)
		}
	}
}

// What the plugin's side has no means of checking is left off, and the rest of the set
// stands.
func TestUnreadableValuesAreLeftOff(t *testing.T) {
	raw := `[["first","string","kept"],["addr","ip","192.0.2.300"],["zone","ip","fe80::1%eth0"],["hw","mac","00:1b"],` +
		`["when","timestamp","yesterday"],["far","timestamp",1e300],["zero","timestamp","0000-01-01T00:00:00Z"],` +
		`["edge","timestamp","0001-01-01T00:00:00+01:00"],["wide","float32",1e39],["last","int64",5]]`
	set, err := decodeValueSet(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.evs) != 2 || set.evs[0].Name != "first" || set.evs[1].Name != "last" || set.refused != 8 {
		t.Fatalf("kept %d, refused %d (%s)", len(set.evs), set.refused, set.reason)
	}
	if set.reason != "an IP address could not be read" {
		t.Fatalf("reason %q", set.reason)
	}
}

// The values of one entry have a size of their own to stay within, whatever each of them
// comes to.
func TestValueSetSizeIsBounded(t *testing.T) {
	big, _ := json.Marshal(strings.Repeat("v", 60000))
	var parts []string
	for i := range 20 {
		parts = append(parts, fmt.Sprintf(`["n%d","string",%s]`, i, big))
	}
	set, err := decodeValueSet(json.RawMessage(`[` + strings.Join(parts, ",") + `]`))
	if err != nil {
		t.Fatal(err)
	}
	var size int
	for _, ev := range set.evs {
		size += ev.Size()
	}
	if size > maxEntryValueBytes || len(set.evs) != 17 || set.refused != 3 {
		t.Fatalf("kept %d values of %d bytes, refused %d", len(set.evs), size, set.refused)
	}
}

// An entry may only refer to a set its own delivery carried.
func TestEntryValueReferenceIsChecked(t *testing.T) {
	ex := &executor{sets: []json.RawMessage{json.RawMessage(`[["a","bool",true]]`)}}
	if set, err := ex.valueSet(json.RawMessage(`0`)); err != nil || len(set.evs) != 1 {
		t.Fatalf("%v %+v", err, set)
	}
	for _, ref := range []string{`1`, `-1`, `0.5`, `"0"`, `null`, `[0]`, `99999999999999999999`} {
		if _, err := ex.valueSet(json.RawMessage(ref)); !errors.Is(err, ErrProtocol) {
			t.Errorf("reference %s: %v", ref, err)
		}
	}
}

// A float32 at the edge of its range is kept, and the three that are not finite are what
// the plugin asked for rather than what a conversion made of a number.
func TestFloat32ValuesInRangeAreKept(t *testing.T) {
	raw := `[["max","float32",3.4028234663852886e38],["min","float32",-3.4028234663852886e38],["tiny","float32",1e-60],` +
		`["inf","float32","Infinity"],["ninf","float32","-Infinity"],["nan","float32","NaN"]]`
	set, err := decodeValueSet(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.evs) != 6 || set.refused != 0 {
		t.Fatalf("kept %d, refused %d (%s)", len(set.evs), set.refused, set.reason)
	}
}

// An entry's own timestamp is held to the same years as a timestamp value: text for a
// time outside them is unreadable, and the time of ingest is used.
func TestEntryTimeYears(t *testing.T) {
	for raw, want := range map[string]bool{
		`"0001-01-01T00:00:00Z"`:      true,
		`"9999-12-31T23:59:59Z"`:      true,
		`"0000-12-31T23:59:59Z"`:      false,
		`"0001-01-01T00:00:00+01:00"`: false,
		`"9999-12-31T23:59:59-01:00"`: false,
	} {
		if _, ok := entryTime(json.RawMessage(raw)); ok != want {
			t.Errorf("%s: read %v, want %v", raw, ok, want)
		}
	}
}
