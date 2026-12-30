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
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gravwell/gravwell/v4/ingest/entry"
)

const (
	// maxEntryValues is the most enumerated values one entry may carry.  The ingest
	// library allows 65,535; this is a number a plugin has a use for.
	maxEntryValues = 256
	// maxEntryValueBytes is the most the enumerated values of one entry may come to once
	// encoded, names and headers included.
	maxEntryValueBytes = 1 << 20
)

// valueSet is a set of enumerated values a plugin attached to entries.  The plugin's side
// hands each distinct set over once per drain and has its entries refer to it, so a set
// is decoded once however many entries carry it.
type valueSet struct {
	evs []entry.EnumeratedValue
	// refused counts the values the host would not attach, and reason says why the
	// first of them was turned down.  The entries are written without them.
	refused int
	reason  string
}

func (s *valueSet) refuse(why string) {
	if s.refused++; s.reason == `` {
		s.reason = why
	}
}

// errRefused marks a value the host will not attach for a reason the plugin's side had
// no means of knowing: its size once encoded, or text that does not read as what it was
// declared to be.  Anything else wrong with a value is something the prelude checks, and
// so can only arrive from a plugin that has taken the prelude apart.
type errRefused string

func (e errRefused) Error() string { return string(e) }

func malformedValue(what string) error {
	return fmt.Errorf("%w: malformed entry value: %s", ErrProtocol, what)
}

// decodeValueSet reads one set as the prelude lays it out: a list of [name, type, value].
func decodeValueSet(raw json.RawMessage) (*valueSet, error) {
	var triples [][]json.RawMessage
	if err := json.Unmarshal(raw, &triples); err != nil {
		return nil, malformedValue("not a list")
	} else if len(triples) == 0 || len(triples) > maxEntryValues {
		return nil, malformedValue(fmt.Sprintf("%d values on one entry", len(triples)))
	}
	set := &valueSet{evs: make([]entry.EnumeratedValue, 0, len(triples))}
	size := entry.EVBlockHeaderLen
	for _, t := range triples {
		var name, typ string
		if len(t) != 3 {
			return nil, malformedValue("not a name, a type and a value")
		} else if err := json.Unmarshal(t[0], &name); err != nil || name == `` {
			return nil, malformedValue("no name")
		} else if err = json.Unmarshal(t[1], &typ); err != nil {
			return nil, malformedValue("no type")
		}
		for i := range set.evs {
			if set.evs[i].Name == name {
				return nil, malformedValue("a name used twice")
			}
		}
		data, err := enumeratedData(typ, t[2])
		var refused errRefused
		if errors.As(err, &refused) {
			set.refuse(string(refused))
			continue
		} else if err != nil {
			return nil, err
		}
		ev := entry.EnumeratedValue{Name: name, Value: data}
		if len(name) > entry.MaxEvNameLength {
			set.refuse(fmt.Sprintf("a name is longer than %d bytes", entry.MaxEvNameLength))
		} else if !ev.Valid() {
			set.refuse("the ingest library does not accept the value")
		} else if size+ev.Size() > maxEntryValueBytes {
			set.refuse(fmt.Sprintf("the values of one entry come to more than %d bytes", maxEntryValueBytes))
		} else {
			size += ev.Size()
			set.evs = append(set.evs, ev)
		}
	}
	return set, nil
}

// enumeratedData builds a value of the named type from its form on the wire.
func enumeratedData(typ string, raw json.RawMessage) (ed entry.EnumeratedData, err error) {
	switch typ {
	case `string`:
		var s string
		if err = json.Unmarshal(raw, &s); err != nil {
			return ed, malformedValue("string")
		} else if len(s) > entry.MaxEvDataLength {
			return ed, errRefused(fmt.Sprintf("a string is longer than %d bytes", entry.MaxEvDataLength))
		}
		return entry.StringEnumData(s), nil
	case `bytes`:
		var b []byte
		if err = json.Unmarshal(raw, &b); err != nil || len(b) > entry.MaxEvDataLength {
			return ed, malformedValue("bytes")
		} else if b == nil {
			b = []byte{} // JSON null and an empty string both decode to nil
		}
		return entry.SliceEnumData(b), nil
	case `bool`:
		var b bool
		if err = json.Unmarshal(raw, &b); err != nil || string(raw) == `null` {
			return ed, malformedValue("bool")
		}
		return entry.BoolEnumData(b), nil
	case `byte`:
		n, err := wireInt(raw, 0, math.MaxUint8)
		return entry.ByteEnumData(byte(n)), err
	case `int8`:
		n, err := wireInt(raw, math.MinInt8, math.MaxInt8)
		return entry.Int8EnumData(int8(n)), err
	case `int16`:
		n, err := wireInt(raw, math.MinInt16, math.MaxInt16)
		return entry.Int16EnumData(int16(n)), err
	case `uint16`:
		n, err := wireInt(raw, 0, math.MaxUint16)
		return entry.Uint16EnumData(uint16(n)), err
	case `int32`:
		n, err := wireInt(raw, math.MinInt32, math.MaxInt32)
		return entry.Int32EnumData(int32(n)), err
	case `uint32`:
		n, err := wireInt(raw, 0, math.MaxUint32)
		return entry.Uint32EnumData(uint32(n)), err
	case `int64`:
		n, err := strconv.ParseInt(wireNumber(raw), 10, 64)
		if err != nil {
			return ed, malformedValue("int64")
		}
		return entry.Int64EnumData(n), nil
	case `uint64`:
		n, err := strconv.ParseUint(wireNumber(raw), 10, 64)
		if err != nil {
			return ed, malformedValue("uint64")
		}
		return entry.Uint64EnumData(n), nil
	case `float32`:
		f, err := wireFloat(raw)
		if err == nil && !math.IsInf(f, 0) && math.IsInf(float64(float32(f)), 0) {
			// converting would store an infinity where the plugin had a number
			return ed, errRefused("a float32 is outside the range of a 32 bit float")
		}
		return entry.Float32EnumData(float32(f)), err
	case `float64`:
		f, err := wireFloat(raw)
		return entry.Float64EnumData(f), err
	case `ip`:
		var s string
		if err = json.Unmarshal(raw, &s); err != nil {
			return ed, malformedValue("ip")
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != `` {
			return ed, errRefused("an IP address could not be read")
		}
		return entry.IPEnumData(net.IP(addr.AsSlice())), nil
	case `mac`:
		var s string
		if err = json.Unmarshal(raw, &s); err != nil {
			return ed, malformedValue("mac")
		}
		addr, err := net.ParseMAC(s)
		if err != nil {
			return ed, errRefused("a MAC address could not be read")
		}
		return entry.MACEnumData(addr), nil
	case `timestamp`:
		ts, err := wireTime(raw)
		return entry.TSEnumData(entry.FromStandard(ts)), err
	case `duration`:
		ms, err := wireFloat(raw)
		// a duration is 64 bits of nanoseconds; math.MaxInt64 itself is not a float64
		if ns := ms * float64(time.Millisecond); err != nil || !(ns >= math.MinInt64 && ns < math.MaxInt64) {
			return ed, malformedValue("duration")
		} else {
			return entry.DurationEnumData(time.Duration(math.Round(ns))), nil
		}
	}
	return ed, malformedValue("unknown type")
}

// wireInt reads an integer small enough to be a JSON number without loss.
func wireInt(raw json.RawMessage, lo, hi float64) (int64, error) {
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || string(raw) == `null` || f != math.Trunc(f) || f < lo || f > hi {
		return 0, malformedValue("integer")
	}
	return int64(f), nil
}

// wireNumber gives the text of a 64 bit integer, which travels as a number where a
// JavaScript number holds it exactly and as decimal text where it does not.
func wireNumber(raw json.RawMessage) string {
	var s string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}

// wireFloat reads a float.  JSON has no way to write the three that are not finite, so
// those arrive as the text JavaScript prints them as.
func wireFloat(raw json.RawMessage) (f float64, err error) {
	var s string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) == nil {
		switch s {
		case `NaN`:
			return math.NaN(), nil
		case `Infinity`:
			return math.Inf(1), nil
		case `-Infinity`:
			return math.Inf(-1), nil
		}
	} else if err = json.Unmarshal(raw, &f); err == nil && string(raw) != `null` {
		return f, nil
	}
	return 0, malformedValue("float")
}

// yearInRange reports whether a time read from text falls in the years the ingest
// library's timestamp is meant for.  RFC 3339 can write the year 0, and an offset can
// carry a time in the year 1 or 9999 over the edge.
func yearInRange(ts time.Time) bool {
	y := ts.UTC().Year()
	return y >= 1 && y <= 9999
}

// wireTime reads a timestamp: epoch milliseconds, or RFC 3339 text for a time finer than
// a millisecond.  Both are held to the years the ingest library's timestamp is meant for.
func wireTime(raw json.RawMessage) (ts time.Time, err error) {
	const (
		first = -62135596800000 // the year 1, in epoch milliseconds
		last  = 253402300800000 // the year 10000
	)
	var s string
	if len(raw) > 0 && raw[0] == '"' {
		if err = json.Unmarshal(raw, &s); err != nil {
			return ts, malformedValue("timestamp")
		} else if ts, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(s)); err != nil {
			return ts, errRefused("a timestamp could not be read")
		} else if !yearInRange(ts) {
			return ts, errRefused("a timestamp is outside the years 1 to 9999")
		}
		return ts, nil
	}
	ms, err := wireFloat(raw)
	if err != nil || math.IsNaN(ms) || math.IsInf(ms, 0) {
		return ts, malformedValue("timestamp")
	} else if ms < first || ms >= last {
		return ts, errRefused("a timestamp is outside the years 1 to 9999")
	}
	// whole milliseconds are kept exact, as they are for an entry's own timestamp
	whole, frac := math.Modf(ms)
	return time.UnixMilli(int64(whole)).Add(time.Duration(frac * float64(time.Millisecond))), nil
}
