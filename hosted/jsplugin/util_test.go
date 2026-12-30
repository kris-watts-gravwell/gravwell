/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// TestGuestUtilities holds the helpers the prelude implements in JavaScript, because the
// engine has none of its own, to what the Go standard library computes for the same input.
func TestGuestUtilities(t *testing.T) {
	inputs := []string{
		"", "a", "abc", "ünïcödé", "\U0001F600 emoji and \u4e2d\u6587", "line\nbreak\ttab\x00nul",
		strings.Repeat("a", 55), strings.Repeat("a", 56), strings.Repeat("a", 63), strings.Repeat("a", 64),
		strings.Repeat("a", 65), strings.Repeat("b", 119), strings.Repeat("b", 120), strings.Repeat("xyz", 1000),
		strings.Repeat("é", 4097), `{"id":"evt-1","actor":{"email":"user@example.com"},"n":1.5e3}`,
	}
	h := run(t, `
		gw.register({
			async poll() {
				const u = gw.util;
				const inputs = await gw.state.getJSON("inputs");
				gw.emit("events", inputs.map((s) => {
					const bytes = u.utf8Encode(s);
					return {
						sha: u.sha256Hex(s),
						shaBytes: u.hex(u.sha256(bytes)),
						hmac: u.hex(u.hmacSha256("key", s)),
						hmacLongKey: u.hex(u.hmacSha256("k".repeat(100), bytes)),
						utf8: u.hex(bytes),
						round: u.utf8Decode(bytes) === s,
						b64: u.base64Encode(s),
						b64url: u.base64UrlEncode(bytes),
						b64round: u.utf8Decode(u.base64Decode(u.base64Encode(s))) === s && u.utf8Decode(u.base64Decode(u.base64UrlEncode(s))) === s,
					};
				}));
				gw.emit("audit", {
					query: u.query({ a: "x y", b: 5, c: true, skip: null, gone: undefined, list: ["1", "2&3"], "k=y": "ü/?" }),
					empty: u.query({}),
					none: u.query(null),
					basic: u.basicAuth("user", "pässword:with:colons"),
					lone: u.hex(u.utf8Encode("\ud800x")),
					badUtf8: u.utf8Decode(new Uint8Array([0x61, 0xff, 0x62, 0xe2, 0x82])),
					overlong: u.utf8Decode(new Uint8Array([0xc0, 0xaf, 0x63, 0xed, 0xa0, 0x80, 0x64, 0xf4, 0x90, 0x80, 0x80])),
					big: (() => {
						const src = '{"id":12345678901234567890,"neg":-9007199254740993,"safe":9007199254740991,"f":1.5,"s":"1234567890123456789","a":[18446744073709551615]}';
						const v = u.parseJSON(src);
						return [JSON.stringify(v) === src, typeof v.id, v.id.rawJSON, typeof v.safe, typeof v.f, JSON.stringify(JSON.parse(src)) === src].join(" ");
					})(),
					small: JSON.stringify(u.parseJSON('{"a":1,"b":[true,null,"x"]}')),
					stateRound: await (async () => {
						const src = '{"cursor":9007199254740993123}';
						await gw.state.putJSON("big", u.parseJSON(src));
						return JSON.stringify(await gw.state.getJSON("big")) === src;
					})(),
				});
				for (const bad of [() => u.sha256(5), () => u.utf8Encode(5), () => u.hex("x"), () => u.utf8Decode("x"), () => u.base64Decode(5), () => u.rateLimiter(0)]) {
					try { bad(); throw new Error("accepted " + bad); } catch (e) { if (!(e instanceof TypeError) && !(e instanceof RangeError)) throw e; }
				}
			},
		});`, nil)
	ib, _ := json.Marshal(inputs)
	h.RT.SetState("inputs", string(ib))
	h.MustPoll()
	var got []struct {
		Sha, ShaBytes, Hmac, HmacLongKey, Utf8, B64, B64url string
		Round, B64round                                     bool
	}
	if err := json.Unmarshal([]byte(h.RT.EntriesFor("test-events")[0].Data), &got); err != nil {
		t.Fatal(err)
	}
	for i, in := range inputs {
		sum := sha256.Sum256([]byte(in))
		mac := hmac.New(sha256.New, []byte("key"))
		mac.Write([]byte(in))
		mac2 := hmac.New(sha256.New, []byte(strings.Repeat("k", 100)))
		mac2.Write([]byte(in))
		g := got[i]
		label := in
		if len(label) > 20 {
			label = label[:20] + "..."
		}
		if g.Sha != hex.EncodeToString(sum[:]) || g.ShaBytes != g.Sha {
			t.Errorf("sha256(%q, %d bytes) = %s, want %x", label, len(in), g.Sha, sum)
		}
		if g.Hmac != hex.EncodeToString(mac.Sum(nil)) || g.HmacLongKey != hex.EncodeToString(mac2.Sum(nil)) {
			t.Errorf("hmac(%q) = %s / %s", label, g.Hmac, g.HmacLongKey)
		}
		if g.Utf8 != hex.EncodeToString([]byte(in)) || !g.Round {
			t.Errorf("utf8(%q) = %s round=%v", label, g.Utf8, g.Round)
		}
		if g.B64 != base64.StdEncoding.EncodeToString([]byte(in)) || g.B64url != base64.RawURLEncoding.EncodeToString([]byte(in)) || !g.B64round {
			t.Errorf("base64(%q) = %s / %s round=%v", label, g.B64, g.B64url, g.B64round)
		}
	}
	var misc struct {
		Query, Empty, None, Basic, Lone, BadUtf8, Overlong, Big, Small string
		StateRound                                                     bool
	}
	if err := json.Unmarshal([]byte(h.RT.EntriesFor("test-audit")[0].Data), &misc); err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(misc.Query)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("a") != "x y" || q.Get("b") != "5" || q.Get("c") != "true" || q.Has("skip") || q.Has("gone") ||
		strings.Join(q["list"], "|") != "1|2&3" || q.Get("k=y") != "ü/?" || len(q) != 5 {
		t.Errorf("query %q parsed as %v", misc.Query, q)
	}
	if misc.Empty != `` || misc.None != `` {
		t.Errorf("empty query: %q %q", misc.Empty, misc.None)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pässword:with:colons")); misc.Basic != want {
		t.Errorf("basic auth %q, want %q", misc.Basic, want)
	}
	// what has no UTF-8 encoding becomes U+FFFD both ways
	if misc.Lone != "efbfbd78" || misc.BadUtf8 != string([]rune(string([]byte{0x61, 0xff, 0x62, 0xe2, 0x82}))) {
		t.Errorf("replacement: %q %q", misc.Lone, misc.BadUtf8)
	}
	// integers past 2^53 survive a parse and stringify, which plain JSON.parse does not manage
	if misc.Big != "true object 12345678901234567890 number number false" || misc.Small != `{"a":1,"b":[true,null,"x"]}` {
		t.Errorf("parseJSON: %q %q", misc.Big, misc.Small)
	}
	if !misc.StateRound {
		t.Error("a 64 bit integer did not survive gw.state.putJSON and getJSON")
	}
	// overlong forms, surrogates and values past U+10FFFF are refused the same way Go refuses them
	if want := string([]rune(string([]byte{0xc0, 0xaf, 0x63, 0xed, 0xa0, 0x80, 0x64, 0xf4, 0x90, 0x80, 0x80}))); misc.Overlong != want {
		t.Errorf("overlong: %q, want %q", misc.Overlong, want)
	}
}
