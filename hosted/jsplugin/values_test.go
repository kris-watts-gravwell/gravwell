/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/ingest/entry"
)

// A plain JavaScript value gets the type the Go ingest library would infer for the Go
// value it corresponds to.
func TestEmitValuesInferred(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				gw.emit("events", "body", 1700000000000, {
					_source: "users",
					count: 42,
					negative: -7,
					ratio: 0.25,
					huge: 1e300,
					big: 9007199254740993n,
					unsigned: 18446744073709551615n,
					ok: true,
					no: false,
					when: new Date(1700000000123),
					raw: new Uint8Array([0, 1, 254, 255]),
					empty: "",
					"ünï \u{1F600}": "ünï \u{1F600}",
					absent: undefined,
					nothing: null,
				});
				gw.emit("events", "no values", 1700000000000, {});
				gw.emit("events", "none that are set", 1700000000000, { a: null, b: undefined });
				gw.emit("events", "no values argument");
				gw.emit("events", "no timestamp", null, { k: "v" });
			},
		});`, nil)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 5 {
		t.Fatalf("got %d entries", len(ents))
	}
	want := map[string]any{
		"_source":        "users",
		"count":          int64(42),
		"negative":       int64(-7),
		"ratio":          float64(0.25),
		"huge":           float64(1e300),
		"big":            int64(9007199254740993),
		"unsigned":       uint64(math.MaxUint64),
		"ok":             true,
		"no":             false,
		"when":           entry.FromStandard(time.UnixMilli(1700000000123)),
		"raw":            []byte{0, 1, 254, 255},
		"empty":          "",
		"ünï \U0001F600": "ünï \U0001F600",
	}
	if !reflect.DeepEqual(ents[0].Values, want) {
		t.Errorf("values:\n got %#v\nwant %#v", ents[0].Values, want)
	}
	if ents[0].Data != "body" || !ents[0].TS.Equal(time.UnixMilli(1700000000000)) {
		t.Errorf("the entry itself changed: %+v", ents[0])
	}
	for i := 1; i <= 3; i++ {
		if ents[i].Values != nil {
			t.Errorf("entry %d should carry no values, has %v", i, ents[i].Values)
		}
	}
	if !reflect.DeepEqual(ents[4].Values, map[string]any{"k": "v"}) {
		t.Errorf("entry 4: %v", ents[4].Values)
	}
	if l := h.RT.LogsAt("error"); len(l) != 0 {
		t.Errorf("unexpected errors: %+v", l)
	}
}

// gw.ev reaches every type the ingest library has.
func TestEmitValuesTyped(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const ev = gw.ev;
				gw.emit("events", "typed", 0, {
					s: ev.string("text"),
					b: ev.bytes(new Uint8Array([9, 8, 7])),
					bs: ev.bytes("as text"),
					t: ev.bool(true),
					u8: ev.byte(255),
					i8: ev.int8(-128),
					i16: ev.int16(-32768),
					u16: ev.uint16(65535),
					i32: ev.int32(-2147483648),
					u32: ev.uint32(4294967295),
					i64: ev.int64(-9223372036854775808n),
					i64n: ev.int64(12),
					i64s: ev.int64("9223372036854775807"),
					u64: ev.uint64("18446744073709551615"),
					u64n: ev.uint64(7),
					f32: ev.float32(1.5),
					f64: ev.float64(3),
					nan: ev.float64(NaN),
					inf: ev.float64(-Infinity),
					ip4: ev.ip("192.0.2.7"),
					ip6: ev.ip("2001:db8::1"),
					mapped: ev.ip("::ffff:192.0.2.7"),
					mac: ev.mac("00:1b:44:11:3a:b7"),
					macDash: ev.mac("00-1B-44-11-3A-B7"),
					macBytes: ev.mac(new Uint8Array([0, 27, 68, 17, 58, 183])),
					ts: ev.timestamp(new Date(1700000000123)),
					tsMs: ev.timestamp(-86400000),
					tsFine: ev.timestamp("2026-01-02T03:04:05.000000001Z"),
					d: ev.duration(1500),
					dFine: ev.duration(0.000001),
					dNeg: ev.duration(-2),
				});
				// a made value says what it is and gives nothing else away
				const v = ev.ip("192.0.2.7");
				if (v.type !== "ip" || !Object.isFrozen(v) || Object.keys(v).length !== 1) throw new Error("a made value is not what it should be");
			},
		});`, nil)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 1 {
		t.Fatalf("got %d entries", len(ents))
	}
	fine, _ := time.Parse(time.RFC3339Nano, "2026-01-02T03:04:05.000000001Z")
	mac, _ := net.ParseMAC("00:1b:44:11:3a:b7")
	want := map[string]any{
		"s":        "text",
		"b":        []byte{9, 8, 7},
		"bs":       []byte("as text"),
		"t":        true,
		"u8":       uint8(255),
		"i8":       int8(-128),
		"i16":      int16(-32768),
		"u16":      uint16(65535),
		"i32":      int32(-2147483648),
		"u32":      uint32(4294967295),
		"i64":      int64(math.MinInt64),
		"i64n":     int64(12),
		"i64s":     int64(math.MaxInt64),
		"u64":      uint64(math.MaxUint64),
		"u64n":     uint64(7),
		"f32":      float32(1.5),
		"f64":      float64(3),
		"inf":      math.Inf(-1),
		"ip4":      net.IP{192, 0, 2, 7},
		"ip6":      net.IP(netip.MustParseAddr("2001:db8::1").AsSlice()),
		"mapped":   net.IP(netip.MustParseAddr("::ffff:192.0.2.7").AsSlice()),
		"mac":      mac,
		"macDash":  mac,
		"macBytes": mac,
		"ts":       entry.FromStandard(time.UnixMilli(1700000000123)),
		"tsMs":     entry.FromStandard(time.UnixMilli(-86400000)),
		"tsFine":   entry.FromStandard(fine),
		"d":        1500 * time.Millisecond,
		"dFine":    time.Nanosecond,
		"dNeg":     -2 * time.Millisecond,
	}
	got := ents[0].Values
	if nan, ok := got["nan"].(float64); !ok || !math.IsNaN(nan) {
		t.Errorf("nan: %#v", got["nan"])
	}
	delete(got, "nan") // NaN is not equal to itself
	for name, w := range want {
		if !reflect.DeepEqual(got[name], w) {
			t.Errorf("%s: got %#v (%T), want %#v (%T)", name, got[name], got[name], w, w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d values, want %d", len(got), len(want))
	}
	if l := h.RT.LogsAt("error"); len(l) != 0 {
		t.Errorf("unexpected errors: %+v", l)
	}
}

// What gw.emit and gw.ev can tell is wrong they refuse on the spot, where the plugin can
// catch it, and nothing is queued for the entry.
func TestEmitValuesRefusedByThePlugin(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const ev = gw.ev;
				const long = "x".repeat(gw.limits.maxValueBytes + 1);
				const many = {};
				for (let i = 0; i <= gw.limits.maxValues; i++) many["v" + i] = i;
				const heavy = {};
				for (let i = 0; i < 20; i++) heavy["v" + i] = "y".repeat(gw.limits.maxValueBytes);
				const bad = {
					"values not an object": () => gw.emit("events", "x", 0, "values"),
					"values an array": () => gw.emit("events", "x", 0, [["a", 1]]),
					"values bytes": () => gw.emit("events", "x", 0, new Uint8Array(2)),
					"object value": () => gw.emit("events", "x", 0, { a: { b: 1 } }),
					"array value": () => gw.emit("events", "x", 0, { a: [1] }),
					"function value": () => gw.emit("events", "x", 0, { a() {} }),
					"symbol value": () => gw.emit("events", "x", 0, { a: Symbol("s") }),
					"name with half a surrogate pair": () => gw.emit("events", "x", 0, { "a\ud800": 1 }),
					"bigint too large": () => gw.emit("events", "x", 0, { a: 2n ** 64n }),
					"bigint too small": () => gw.emit("events", "x", 0, { a: -(2n ** 63n) - 1n }),
					"empty name": () => gw.emit("events", "x", 0, { "": 1 }),
					"long name": () => gw.emit("events", "x", 0, { ["n".repeat(gw.limits.maxValueNameBytes + 1)]: 1 }),
					"long string": () => gw.emit("events", "x", 0, { a: long }),
					"long bytes": () => gw.emit("events", "x", 0, { a: new Uint8Array(gw.limits.maxValueBytes + 1) }),
					"too many": () => gw.emit("events", "x", 0, many),
					"too heavy": () => gw.emit("events", "x", 0, heavy),
					"forged value": () => gw.emit("events", "x", 0, { a: { type: "ip" } }),
					"ev.string": () => ev.string(5),
					"ev.string long": () => ev.string(long),
					"ev.bytes": () => ev.bytes(5),
					"ev.bool": () => ev.bool(1),
					"ev.byte range": () => ev.byte(256),
					"ev.byte fraction": () => ev.byte(1.5),
					"ev.byte text": () => ev.byte("1"),
					"ev.int8": () => ev.int8(128),
					"ev.int16": () => ev.int16(-32769),
					"ev.uint16": () => ev.uint16(-1),
					"ev.int32": () => ev.int32(2147483648),
					"ev.uint32": () => ev.uint32(4294967296),
					"ev.int64 unsafe": () => ev.int64(2 ** 60),
					"ev.int64 range": () => ev.int64(2n ** 63n),
					"ev.int64 text": () => ev.int64("12.5"),
					"ev.int64 hex": () => ev.int64("0x10"),
					"ev.uint64 negative": () => ev.uint64(-1),
					"ev.uint64 range": () => ev.uint64("18446744073709551616"),
					"ev.float64": () => ev.float64("1.5"),
					"ev.float32": () => ev.float32(1n),
					"ev.float32 range": () => ev.float32(1e39),
					"ev.float32 negative range": () => ev.float32(-3.5e38),
					"ev.ip text": () => ev.ip("not an address"),
					"ev.ip octet": () => ev.ip("192.0.2.256"),
					"ev.ip zone": () => ev.ip("fe80::1%eth0"),
					"ev.ip type": () => ev.ip(5),
					"ev.mac short": () => ev.mac("00:1b:44"),
					"ev.mac mixed": () => ev.mac("00:1b-44:11-3a:b7"),
					"ev.mac bytes": () => ev.mac(new Uint8Array(5)),
					"ev.timestamp empty": () => ev.timestamp(""),
					"ev.timestamp type": () => ev.timestamp(true),
					"ev.duration": () => ev.duration(Infinity),
					"ev.duration range": () => ev.duration(1e16),
					"ev.duration text": () => ev.duration("5"),
				};
				const accepted = [];
				for (const [name, f] of Object.entries(bad)) {
					try { f(); accepted.push(name); }
					catch (e) { if (!(e instanceof TypeError) && !(e instanceof RangeError)) throw new Error(name + ": " + e); }
				}
				if (accepted.length) throw new Error("accepted: " + accepted.join(", "));
				gw.emit("events", "the one entry", 0, { a: 1 });
			},
		});`, nil)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 1 || ents[0].Data != "the one entry" {
		t.Fatalf("a refused emit left something behind: %+v", ents)
	}
}

// A string is measured in characters by the plugin's side, as an entry's body is.  One
// that passes there and is too long in bytes is left off by the host, which writes the
// entry and says so.
func TestEmitValuesRefusedByTheHost(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const wide = "\u00e9".repeat(gw.limits.maxValueBytes - 10); // two bytes a character
				gw.emit("events", "one", 0, { kept: "yes", wide });
				gw.emit("events", "two", 0, { kept: "yes", wide });
				gw.emit("events", "three", 0, { ["\u00e9".repeat(gw.limits.maxValueNameBytes)]: 1, kept: 2 });
				gw.emit("events", "four", 0, {
					when: gw.ev.timestamp("last tuesday"), far: gw.ev.timestamp(1e300), kept: 3,
					// a date that did not parse does not cost the plugin the record
					unparsed: new Date("nope"), nan: gw.ev.timestamp(NaN), endless: gw.ev.timestamp(Infinity),
					yearZero: gw.ev.timestamp("0000-06-01T00:00:00Z"), pastTheEnd: gw.ev.timestamp("9999-12-31T23:59:59-01:00"),
				});
				gw.emit("events", "five", 0, { only: wide });
			},
		});`, nil)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 5 {
		t.Fatalf("got %d entries", len(ents))
	}
	for i, want := range []map[string]any{{"kept": "yes"}, {"kept": "yes"}, {"kept": int64(2)}, {"kept": int64(3)}, nil} {
		if !reflect.DeepEqual(ents[i].Values, want) {
			t.Errorf("entry %d: got %v, want %v", i, keys(ents[i].Values), want)
		}
	}
	errs := h.RT.LogsAt("error")
	if len(errs) != 1 || errs[0].Fields["values"] != "11" || !strings.Contains(errs[0].Fields["reason"], "string is longer") {
		t.Fatalf("expected one error counting eleven values: %+v", errs)
	}
	for _, l := range h.RT.Logs() {
		for _, v := range l.Fields {
			if strings.Contains(v, "é") || strings.Contains(v, "tuesday") || strings.Contains(v, "unreadable") {
				t.Fatalf("a refused value was written to the log: %.80s", v)
			}
		}
	}
}

func keys(m map[string]any) (out []string) {
	for k := range m {
		out = append(out, fmt.Sprintf("%.20s", k))
	}
	return
}

// The entries of a page usually carry the same few values.  Each distinct set goes to the
// host once per delivery, which is what keeps a large value on many entries from being
// copied for every one of them on the way out of the plugin.
func TestEmitValueSetsAreSharedAndKeptApart(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const session = "s".repeat(60000);
				const shared = { _source: "messages", _session: session };
				for (let i = 0; i < 3000; i++) gw.emit("events", "m" + i, 0, shared);
				// 3000 copies of the set would be 180 MB, far past what one delivery may carry
				await gw.flush();
				for (let i = 0; i < 300; i++) gw.emit("events", "n" + i, 0, { _source: "notes", n: i % 3, last: i === 299 });
				// a set is what it was when the entry was queued
				const changing = { stage: "first" };
				gw.emit("audit", "a", 0, changing);
				changing.stage = "second";
				gw.emit("audit", "b", 0, changing);
				await gw.flush();
				// and a set from an earlier delivery is not there to be confused with
				gw.emit("audit", "c", 0, { stage: "third" });
				gw.emit("audit", "d", 0, changing);
				// the same names and text with another type is another set
				gw.emit("audit", "e", 0, { stage: gw.ev.bytes("second") });
				// a frozen object is taken as unchanged without being looked at, which it is
				const frozen = Object.freeze({ stage: "frozen", n: 1 });
				gw.emit("audit", "f", 0, frozen);
				gw.emit("audit", "g", 0, frozen);
				await gw.flush();
				gw.emit("audit", "h", 0, frozen);
				// bytes can change under the same object, so they are read every time
				const raw = new Uint8Array([1]);
				const holder = Object.freeze({ stage: raw });
				gw.emit("audit", "i", 0, holder);
				raw[0] = 2;
				gw.emit("audit", "j", 0, holder);
			},
		});`, nil)
	h.MustPoll()
	msgs := h.RT.EntriesFor("test-events")
	if len(msgs) != 3300 {
		t.Fatalf("got %d entries", len(msgs))
	}
	session := strings.Repeat("s", 60000)
	for i, e := range msgs[:3000] {
		if e.Data != fmt.Sprintf("m%d", i) || e.Values["_source"] != "messages" || e.Values["_session"] != session || len(e.Values) != 2 {
			t.Fatalf("message %d: %q with %d values", i, e.Data, len(e.Values))
		}
	}
	for i, e := range msgs[3000:] {
		want := map[string]any{"_source": "notes", "n": int64(i % 3), "last": i == 299}
		if !reflect.DeepEqual(e.Values, want) {
			t.Fatalf("note %d: %v", i, e.Values)
		}
	}
	var stages []any
	for _, e := range h.RT.EntriesFor("test-audit") {
		stages = append(stages, e.Values["stage"])
	}
	if want := []any{"first", "second", "third", "second", []byte("second"), "frozen", "frozen", "frozen", []byte{1}, []byte{2}}; !reflect.DeepEqual(stages, want) {
		t.Fatalf("stages %#v", stages)
	}
}

// A runtime may add values of its own to an entry it is handed.  Entries that share a set
// must not share the memory that would be added to.
func TestEmitValuesAreTheEntrysOwn(t *testing.T) {
	h := run(t, `
		gw.register({ async poll() { for (let i = 0; i < 4; i++) gw.emit("events", "e" + i, 0, { a: 1, b: "two" }); } });`, nil)
	var seen []entry.Entry
	h.RT.OnWrite = func(e *entry.Entry) {
		// what an attaching runtime does: one more value on its own copy
		if err := e.AddEnumeratedValueEx("host", int64(len(seen))); err != nil {
			t.Error(err)
		}
		seen = append(seen, *e)
	}
	h.MustPoll()
	if len(seen) != 4 {
		t.Fatalf("got %d entries", len(seen))
	}
	for i := range seen {
		if v, ok := seen[i].GetEnumeratedValue("host"); !ok || v != int64(i) {
			t.Errorf("entry %d sees host=%v", i, v)
		}
		if v, _ := seen[i].GetEnumeratedValue("b"); v != "two" || len(seen[i].EnumeratedValues()) != 3 {
			t.Errorf("entry %d: %v", i, seen[i].EnumeratedValues())
		}
	}
}

// The address check on the plugin's side is its own code.  It has to agree with the one
// the host uses, or a value would pass one and be dropped by the other.
func TestIPValuesAgreeWithTheHost(t *testing.T) {
	addrs := []string{
		"0.0.0.0", "255.255.255.255", "192.0.2.1", "192.0.2.01", "192.0.2", "192.0.2.1.5", "1.2.3.-4", " 192.0.2.1", "192.0.2.1 ",
		"::", "::1", "1::", "2001:db8::", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9",
		"1::2::3", ":1", "1:", ":::", "::1::", "12345::", "g::1", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::3:4:5:6:7:8", "1:2:3:4::5:6:7:8",
		"::ffff:192.0.2.1", "::192.0.2.1", "64:ff9b::192.0.2.1", "1:2:3:4:5:6:192.0.2.1", "1:2:3:4:5:6:7:192.0.2.1", "::ffff:192.0.2.256",
		"1:2:3:4:5:192.0.2.1", "192.0.2.1::", "::192.0.2.1:1", "fe80::1%eth0", "", "::ffff:1.2.3", "1.2.3.4:80", "[::1]",
	}
	b, _ := json.Marshal(addrs)
	h := run(t, `
		gw.register({
			async poll() {
				const out = [];
				for (const a of `+string(b)+`) {
					try { gw.ev.ip(a); out.push(true); } catch (e) { out.push(false); }
				}
				gw.emit("events", JSON.stringify(out));
			},
		});`, nil)
	h.MustPoll()
	var got []bool
	if err := json.Unmarshal([]byte(h.RT.Entries()[0].Data), &got); err != nil || len(got) != len(addrs) {
		t.Fatalf("%v: %d answers for %d addresses", err, len(got), len(addrs))
	}
	for i, a := range addrs {
		addr, err := netip.ParseAddr(a)
		want := err == nil && addr.Zone() == ""
		if got[i] != want {
			t.Errorf("%q: the plugin's side says %v, the host says %v", a, got[i], want)
		}
	}
}

// Values count against what one delivery may carry like everything else, so a plugin
// that queues more than that without a flush is stopped, not the host.
func TestEmitValuesAreBounded(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				// every set is different, so every one of them has to be handed over
				const pad = "p".repeat(60000);
				for (let i = 0; i < 2000; i++) gw.emit("events", "x", 0, { pad, i });
			},
		});`, nil)
	_, err := h.Poll()
	if err == nil {
		t.Fatal("expected the poll to fail")
	}
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries were written", n)
	}
	// and the plugin is usable afterwards
	if bytes.Contains([]byte(err.Error()), []byte("ppppp")) {
		t.Fatalf("the error echoes plugin data: %.200s", err)
	}
}
