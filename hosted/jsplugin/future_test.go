/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// TestMeasureFutureCrypto checks, and times, the two pieces of cryptography that plugins
// not yet written would have to do inside the engine: an RS256 signature, which is what
// Okta's private_key_jwt client authentication needs, and an AWS Signature Version 4,
// which is what SQS needs.  Both are computed in JavaScript with nothing from the host
// and compared with what Go's standard library produces.
func TestMeasureFutureCrypto(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key.Precompute()
	msg := []byte(`eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJjbGllbnQiLCJzdWIiOiJjbGllbnQiLCJhdWQiOiJodHRwczovL2V4YW1wbGUub2t0YS5jb20vb2F1dGgyL3YxL3Rva2VuIn0`)
	digest := sha256.Sum256(msg)
	want, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	// SigV4 for a fixed request, the reference computed here with crypto/hmac
	const secret, date, region, service = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20261201", "us-east-1", "sqs"
	mac := func(k []byte, s string) []byte {
		m := hmac.New(sha256.New, k)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	canonical := "POST\n/\n\ncontent-type:application/x-amz-json-1.0\nhost:sqs.us-east-1.amazonaws.com\nx-amz-date:20261201T000000Z\nx-amz-target:AmazonSQS.ReceiveMessage\n\ncontent-type;host;x-amz-date;x-amz-target\n" +
		hex.EncodeToString(func() []byte {
			s := sha256.Sum256([]byte(`{"QueueUrl":"https://sqs.us-east-1.amazonaws.com/123456789012/q","MaxNumberOfMessages":10}`))
			return s[:]
		}())
	cr := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n20261201T000000Z\n" + date + "/" + region + "/" + service + "/aws4_request\n" + hex.EncodeToString(cr[:])
	wantSig := hex.EncodeToString(mac(mac(mac(mac(mac([]byte("AWS4"+secret), date), region), service), "aws4_request"), toSign))

	h := run(t, `
		const u = gw.util;
		const big = (hex) => BigInt("0x" + hex);
		function modPow(b, e, m) {
			let r = 1n;
			b %= m;
			while (e > 0n) {
				if (e & 1n) r = (r * b) % m;
				e >>= 1n;
				b = (b * b) % m;
			}
			return r;
		}
		// RSASSA-PKCS1-v1_5 with SHA-256, using the CRT parameters of the private key
		function rs256(k, message) {
			const size = k.n.length / 2;
			const prefix = "3031300d060960864801650304020105000420";
			const hash = u.sha256Hex(message);
			const em = "0001" + "ff".repeat(size - 3 - (prefix.length + hash.length) / 2) + "00" + prefix + hash;
			const m = big(em), p = big(k.p), q = big(k.q);
			const m1 = modPow(m, big(k.dp), p), m2 = modPow(m, big(k.dq), q);
			let hq = ((m1 - m2) * big(k.qinv)) % p;
			if (hq < 0n) hq += p;
			return (m2 + hq * q).toString(16).padStart(size * 2, "0");
		}
		function sigv4(a) {
			const hm = (k, s) => u.hmacSha256(k, s);
			const kSigning = hm(hm(hm(hm("AWS4" + a.secret, a.date), a.region), a.service), "aws4_request");
			const toSign = "AWS4-HMAC-SHA256\n" + a.amzDate + "\n" + a.date + "/" + a.region + "/" + a.service + "/aws4_request\n" + u.sha256Hex(a.canonical);
			return u.hex(hm(kSigning, toSign));
		}
		gw.register({
			async poll() {
				const k = await gw.state.getJSON("key");
				const a = await gw.state.getJSON("aws");
				const out = {};
				let t0 = performance.now();
				out.rsa = rs256(k, k.message);
				out.rsaMs = performance.now() - t0;
				t0 = performance.now();
				for (let i = 0; i < 10; i++) out.sig = sigv4(a);
				out.sigMs = (performance.now() - t0) / 10;
				gw.emit("events", out);
			},
		});`, nil)
	kb, _ := json.Marshal(map[string]string{
		"n": hex.EncodeToString(key.N.Bytes()), "p": hex.EncodeToString(key.Primes[0].Bytes()), "q": hex.EncodeToString(key.Primes[1].Bytes()),
		"dp": hex.EncodeToString(key.Precomputed.Dp.Bytes()), "dq": hex.EncodeToString(key.Precomputed.Dq.Bytes()),
		"qinv": hex.EncodeToString(key.Precomputed.Qinv.Bytes()), "message": string(msg),
	})
	ab, _ := json.Marshal(map[string]string{"secret": secret, "date": date, "amzDate": "20261201T000000Z", "region": region, "service": service, "canonical": canonical})
	h.RT.SetState("key", string(kb))
	h.RT.SetState("aws", string(ab))
	h.MustPoll()
	var out struct {
		RSA   string  `json:"rsa"`
		RSAMs float64 `json:"rsaMs"`
		Sig   string  `json:"sig"`
		SigMs float64 `json:"sigMs"`
	}
	if err = json.Unmarshal([]byte(h.RT.Entries()[0].Data), &out); err != nil {
		t.Fatal(err)
	}
	if out.RSA != hex.EncodeToString(want) {
		t.Fatalf("RS256 signature computed in the engine does not match crypto/rsa:\n got %s\nwant %x", out.RSA, want)
	}
	if out.Sig != wantSig {
		t.Fatalf("SigV4 signature computed in the engine does not match crypto/hmac:\n got %s\nwant %s", out.Sig, wantSig)
	}
	t.Logf("RS256 signature with a 2048 bit key, in the engine: %.0f ms", out.RSAMs)
	t.Logf("AWS SigV4 signature (five HMACs and two hashes), in the engine: %.1f ms", out.SigMs)
}
