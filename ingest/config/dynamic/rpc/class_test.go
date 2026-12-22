/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package rpc

import (
	"errors"
	"strings"
	"testing"

	"uuid"
)

// TestClassThatCannotBeStatedIsRefusedUpFront covers a class that would not survive the
// handshake.  The client signs its class as the bytes it holds and sends it as a JSON
// string, and JSON replaces every byte that is not valid UTF-8, so the server would check
// the signature against a class nobody signed.  A Latin-1 "café" out of a hand edited
// config file is enough.  That has to be refused as the configuration mistake it is,
// before anything is sent, and never as an authentication failure, which sends an operator
// to look at the credential.
func TestClassThatCannotBeStatedIsRefusedUpFront(t *testing.T) {
	h := newHarness(t, nil)
	for _, class := range []string{"caf\xe9", "\xff\xfe", strings.Repeat(`x`, MaxClassLen+1)} {
		sess, err := h.dial(t, ClientConfig{ID: uuid.New(), Class: class})
		if err == nil {
			sess.Close()
			t.Errorf("class %q: dialed", class)
			continue
		}
		if errors.Is(err, ErrAuthFailed) {
			t.Errorf("class %q: refused as an authentication failure, %v", class, err)
		}
		if !strings.Contains(err.Error(), `class`) {
			t.Errorf("class %q: the refusal does not say the class is the problem, %v", class, err)
		}
		if ValidClass(class) == nil {
			t.Errorf("class %q: ValidClass accepts what Dial refuses", class)
		}
	}
	h.noneAccepted(t)

	// the control: classes that JSON has to escape, and that do survive, are accepted and
	// the server holds exactly what was configured
	for _, class := range []string{``, "café", "<&> ", "nul\x00", strings.Repeat(`x`, MaxClassLen)} {
		if err := ValidClass(class); err != nil {
			t.Errorf("class %q: %v", class, err)
		}
		sess, err := h.dial(t, ClientConfig{ID: uuid.New(), Class: class})
		if err != nil {
			t.Fatalf("class %q: %v", class, err)
		}
		if got := h.accepted(t).Class(); got != class {
			t.Errorf("class %q: the server holds %q", class, got)
		}
		sess.Close()
	}
}

// TestHandshakeFitsUnderASmallSessionLimit covers a session limit configured smaller than
// a certificate.  The handshake has its own fixed limit, so such a setting restricts the
// messages of a session and does not make authenticating impossible.
func TestHandshakeFitsUnderASmallSessionLimit(t *testing.T) {
	const small = 4 * 1024 // far below the nine kilobytes or so a certificate and signature take
	h := newHarnessWith(t, ServerConfig{MaxPayloadBytes: small})
	sess, err := h.dial(t, ClientConfig{ID: uuid.New(), Class: strings.Repeat(`x`, MaxClassLen), MaxPayloadBytes: small})
	if err != nil {
		t.Fatalf("a session limit of %d bytes made the handshake fail: %v", small, err)
	}
	defer sess.Close()
	if err = sess.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}
