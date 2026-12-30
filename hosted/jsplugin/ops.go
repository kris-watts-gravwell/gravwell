/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/crewjam/rfc5424"
	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/quickjs"
	"github.com/gravwell/gravwell/v4/hosted/storage"
	"github.com/gravwell/gravwell/v4/ingest/entry"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

const (
	maxEntryBytes   = 8 << 20
	maxStateKey     = 256
	maxStateValue   = 1 << 20
	maxLogMessage   = 4096
	maxLogFields    = 32
	maxLogFieldName = 32
	maxLogFieldVal  = 1024
	maxLogsPerPoll  = 1000
	maxStatusText   = 1024
	maxSleep        = 24 * time.Hour
	// maxDeferredOps is the most HTTP requests and sleeps one drain may hold.  Each one
	// is a goroutine on the host for as long as it lasts, so the number a plugin can
	// have outstanding has to be one the host chose.
	maxDeferredOps = 256
)

// answer is the host's reply to one operation, [id, ok, value, payloadIndex] on the wire.
type answer struct {
	id      uint64
	ok      bool
	value   any
	payload int // index into the payloads handed over beside the answers, -1 for none
}

func (a answer) MarshalJSON() ([]byte, error) {
	return json.Marshal([4]any{a.id, a.ok, a.value, a.payload})
}

// executor carries out the operations a plugin queued during one poll.
type executor struct {
	job  *Job
	rt   hosted.Runtime
	logs int // log lines accepted so far this poll
	// dropped counts what was thrown away so that one line can say so at the end
	droppedLogs  int
	badTimes     int
	oversized    int
	badValues    int
	badValueWhy  string
	answers      []answer
	payloads     []quickjs.Arg
	answersMutex sync.Mutex
	// tags are the tags negotiated during this poll, by stream.  They are not kept any
	// longer than that: a tag's number belongs to the runtime that negotiated it, and
	// the next poll may be handed a different runtime.
	tags map[string]entry.EntryTag
	// sets are the sets of enumerated values the current drain brought with it, and
	// decoded holds the ones an entry has referred to so far.
	sets    []json.RawMessage
	decoded []*valueSet
}

func newExecutor(j *Job, rt hosted.Runtime) *executor {
	return &executor{job: j, rt: rt, tags: make(map[string]entry.EntryTag, len(j.plugin.Manifest.Streams))}
}

// finish reports what was dropped over the course of a poll.
func (ex *executor) finish() {
	if ex.droppedLogs > 0 {
		ex.rt.Warn("plugin log lines dropped, too many in one poll",
			log.KV("dropped", ex.droppedLogs), log.KV("limit", maxLogsPerPoll))
	}
	if ex.oversized > 0 {
		ex.rt.Error("plugin entries were over the size limit and were dropped",
			log.KV("entries", ex.oversized), log.KV("limit", maxEntryBytes))
	}
	if ex.badValues > 0 {
		ex.rt.Error("plugin entries carried enumerated values the host could not attach, the entries were written without them",
			log.KV("values", ex.badValues), log.KV("reason", ex.badValueWhy))
	}
	if ex.badTimes > 0 {
		ex.rt.Warn("plugin entries carried timestamps that could not be read, the time of ingest was used",
			log.KV("entries", ex.badTimes))
	}
}

func (ex *executor) answer(id uint64, value any) {
	if id == 0 {
		return
	}
	ex.answersMutex.Lock()
	ex.answers = append(ex.answers, answer{id: id, ok: true, value: value, payload: -1})
	ex.answersMutex.Unlock()
}

func (ex *executor) answerPayload(id uint64, value any, p quickjs.Arg) {
	if id == 0 {
		return
	}
	ex.answersMutex.Lock()
	ex.answers = append(ex.answers, answer{id: id, ok: true, value: value, payload: len(ex.payloads)})
	ex.payloads = append(ex.payloads, p)
	ex.answersMutex.Unlock()
}

func (ex *executor) fail(id uint64, e *opError) {
	if id == 0 {
		return
	}
	ex.answersMutex.Lock()
	ex.answers = append(ex.answers, answer{id: id, value: e, payload: -1})
	ex.answersMutex.Unlock()
}

// run carries out one drain's worth of operations and returns the answers, already laid
// out as the arguments of the prelude's resolve function: the JSON first, payloads after.
//
// Operations are taken in the order the plugin queued them.  Everything but HTTP requests
// and sleeps is done on the spot.  Those two are gathered and run together at the end,
// which is how a plugin that issues several requests at once gets them concurrently.
//
// An error from here abandons the poll.  That is reserved for the cases where carrying on
// would be wrong: an entry that could not be written, an emit to a stream the manifest
// does not declare, a queue that is not what the prelude produces.  A failed state or
// HTTP operation is the plugin's to handle and comes back to it as a rejected promise.
func (ex *executor) run(ctx context.Context, d *drained) (answers []answer, args []quickjs.Arg, err error) {
	ex.answers, ex.payloads = ex.answers[:0], nil
	ex.sets, ex.decoded = d.meta.Values, nil
	var deferred []guestOp
	for i := range d.meta.Ops {
		op := &d.meta.Ops[i]
		var payload *quickjs.Part
		if op.Payload >= 0 {
			if op.Payload >= len(d.payloads) {
				return nil, nil, fmt.Errorf("%w: operation refers to payload %d of %d", ErrProtocol, op.Payload, len(d.payloads))
			}
			payload = &d.payloads[op.Payload]
		}
		switch op.Name {
		case `emit`:
			if err = ex.emit(op, payload); err != nil {
				return nil, nil, err
			}
		case `log`:
			ex.log(op)
		case `status`:
			ex.status(op)
		case `flush`:
			ex.answer(op.ID, nil) // everything queued ahead of it has been done by now
		case `get`:
			ex.stateGet(op)
		case `put`:
			ex.statePut(op, payload)
		case `http`, `sleep`:
			if len(deferred) >= maxDeferredOps {
				ex.fail(op.ID, opErr(`EQUEUE`, "more than %d requests and sleeps outstanding at once", maxDeferredOps))
				break
			}
			deferred = append(deferred, *op)
		default:
			ex.fail(op.ID, opErr(`EINVAL`, "unknown host operation %q", clipText(op.Name, 64)))
		}
		if err = ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	if len(deferred) > 0 {
		if err = ex.runDeferred(ctx, deferred, d.payloads); err != nil {
			return nil, nil, err
		}
	}
	if len(ex.answers) == 0 {
		return nil, nil, nil
	}
	enc, err := json.Marshal(ex.answers)
	if err != nil {
		return nil, nil, err
	}
	args = append(make([]quickjs.Arg, 0, len(ex.payloads)+1), quickjs.TextBytes(enc))
	return ex.answers, append(args, ex.payloads...), nil
}

// runDeferred performs the HTTP requests and sleeps of one drain, at most MaxConcurrent
// at a time, and returns once every one of them has an answer.
func (ex *executor) runDeferred(ctx context.Context, ops []guestOp, payloads []quickjs.Part) error {
	sem := make(chan struct{}, ex.job.http.opts.MaxConcurrent)
	// Every response of this drain is held here until the last request is done and is
	// then copied into the instance, so together they may be no larger than what the
	// instance could take in.  Without this the host would buffer on a plugin's behalf
	// without any limit that is the plugin's.
	var budget atomic.Int64
	budget.Store(int64(ex.job.limits.memory))
	var wg sync.WaitGroup
	for i := range ops {
		op := &ops[i]
		var payload *quickjs.Part
		if op.Payload >= 0 && op.Payload < len(payloads) {
			payload = &payloads[op.Payload]
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if op.Name == `sleep` {
				ex.sleep(ctx, op) // a sleep holds no slot, it is not doing anything
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				ex.fail(op.ID, opErr(`ECANCELED`, "request was cancelled"))
				return
			}
			ex.http(ctx, op, payload, &budget)
		}()
	}
	wg.Wait()
	// the poll's own context ending is not something to hand back to the plugin as an
	// answer and carry on from: the poll is over
	return ctx.Err()
}

func (ex *executor) http(ctx context.Context, op *guestOp, payload *quickjs.Part, budget *atomic.Int64) {
	var a struct {
		Method   string            `json:"m"`
		URL      string            `json:"u"`
		Headers  map[string]string `json:"h"`
		Timeout  float64           `json:"t"`
		Binary   bool              `json:"b"`
		NoFollow bool              `json:"r"`
	}
	if err := json.Unmarshal(op.Args, &a); err != nil {
		ex.fail(op.ID, opErr(`EINVAL`, "malformed request"))
		return
	}
	req := httpRequest{Method: a.Method, URL: a.URL, Headers: a.Headers, Binary: a.Binary, NoFollow: a.NoFollow}
	if a.Timeout > 0 && a.Timeout < float64(math.MaxInt32) {
		req.Timeout = time.Duration(a.Timeout * float64(time.Millisecond))
	}
	if payload != nil {
		req.Body = payload.Data
	}
	resp, oe := ex.job.http.do(ctx, req, budget)
	if oe != nil {
		ex.fail(op.ID, oe)
		return
	}
	if resp.Binary {
		ex.answerPayload(op.ID, resp, quickjs.Binary(resp.Body))
	} else {
		ex.answerPayload(op.ID, resp, quickjs.TextBytes(resp.Body))
	}
}

func (ex *executor) sleep(ctx context.Context, op *guestOp) {
	var ms float64
	if err := json.Unmarshal(op.Args, &ms); err != nil || !(ms >= 0) {
		ex.fail(op.ID, opErr(`EINVAL`, "sleep needs a duration in milliseconds"))
		return
	}
	d := maxSleep
	if ms < float64(maxSleep/time.Millisecond) {
		d = time.Duration(ms * float64(time.Millisecond))
	}
	tmr := time.NewTimer(d)
	defer tmr.Stop()
	select {
	case <-tmr.C:
		ex.answer(op.ID, false)
	case <-ex.rt.Context().Done():
		ex.answer(op.ID, true) // the ingester is stopping, tell the plugin so
	case <-ctx.Done():
		ex.answer(op.ID, true)
	}
}

func (ex *executor) emit(op *guestOp, payload *quickjs.Part) error {
	var args [3]json.RawMessage // the stream, the timestamp and, when there are any, the values
	var stream string
	if err := json.Unmarshal(op.Args, &args); err != nil {
		return fmt.Errorf("%w: malformed emit", ErrProtocol)
	} else if err = json.Unmarshal(args[0], &stream); err != nil {
		return fmt.Errorf("%w: malformed emit", ErrProtocol)
	}
	if payload == nil {
		return fmt.Errorf("%w: emit without data", ErrProtocol)
	} else if len(payload.Data) > maxEntryBytes {
		// gw.emit refuses what it can tell is too large, so that the plugin can deal
		// with it.  What gets this far is dropped and reported: abandoning the poll
		// over it would bring the same record back on the next one, forever.
		ex.oversized++
		return nil
	}
	tag, err := ex.tag(stream)
	if err != nil {
		return err
	}
	ts, ok := entryTime(args[1])
	if !ok {
		ex.badTimes++
	}
	ent := entry.Entry{TS: entry.FromStandard(ts), Tag: tag, Data: payload.Data}
	if len(args[2]) > 0 {
		set, err := ex.valueSet(args[2])
		if err != nil {
			return err
		}
		if set.refused > 0 {
			if ex.badValues += set.refused; ex.badValueWhy == `` {
				ex.badValueWhy = set.reason
			}
		}
		// the entry gets a slice of its own, a runtime is free to add to what it is handed
		if err = ent.AddEnumeratedValues(set.evs); err != nil {
			return fmt.Errorf("%w: %w", ErrProtocol, err)
		}
	}
	if err = ex.rt.Write(ent); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

// valueSet returns the set of enumerated values an entry refers to by its place in the
// list the drain carried, decoding it the first time it is asked for.
func (ex *executor) valueSet(raw json.RawMessage) (*valueSet, error) {
	var idx int
	if err := json.Unmarshal(raw, &idx); err != nil || string(raw) == `null` || idx < 0 || idx >= len(ex.sets) {
		return nil, fmt.Errorf("%w: entry refers to values that were not handed over", ErrProtocol)
	}
	if ex.decoded == nil {
		ex.decoded = make([]*valueSet, len(ex.sets))
	}
	if ex.decoded[idx] == nil {
		set, err := decodeValueSet(ex.sets[idx])
		if err != nil {
			return nil, err
		}
		ex.decoded[idx] = set
	}
	return ex.decoded[idx], nil
}

// tag resolves a stream to its tag, negotiating it the first time it is used.  A stream
// the manifest does not declare, or the instance did not select, has no tag: the set of tags an instance may write to is
// fixed by its manifest and configuration before any plugin code runs.
func (ex *executor) tag(stream string) (entry.EntryTag, error) {
	j := ex.job
	if tag, ok := ex.tags[stream]; ok {
		return tag, nil
	}
	for _, s := range j.cfg.Streams() {
		if s != stream {
			continue
		}
		name := j.cfg.TagFor(stream)
		tag, err := ex.rt.NegotiateTag(name)
		if err != nil {
			return 0, fmt.Errorf("failed to negotiate tag %q for stream %q: %w", name, stream, err)
		}
		ex.tags[stream] = tag
		return tag, nil
	}
	return 0, fmt.Errorf("plugin emitted to stream %q, which its manifest does not declare or its configuration does not select", clipText(stream, 64))
}

// entryTime reads an entry timestamp: epoch milliseconds, or an RFC 3339 string, which is
// how a timestamp finer than a millisecond gets through.  Zero means now.  ok is false
// when what was there could not be read as a time, and now is returned for that too: a
// record with a timestamp the plugin's author did not anticipate is still a record.
func entryTime(raw json.RawMessage) (ts time.Time, ok bool) {
	var ms float64
	if err := json.Unmarshal(raw, &ms); err == nil {
		switch {
		case ms == 0:
			return time.Now(), true
		case ms > 0 && ms < 253402300800000: // the year 10000
			// whole milliseconds are kept exact, dividing down to seconds first would
			// smear them across the float's last digits
			whole, frac := math.Modf(ms)
			return time.UnixMilli(int64(whole)).Add(time.Duration(frac * float64(time.Millisecond))), true
		}
		return time.Now(), false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if ts, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(s)); err == nil && yearInRange(ts) {
			return ts, true
		}
	}
	return time.Now(), false
}

func (ex *executor) stateGet(op *guestOp) {
	var key string
	if err := json.Unmarshal(op.Args, &key); err != nil || !validStateKey(key) {
		ex.fail(op.ID, opErr(`EINVAL`, "a state key must be 1 to %d bytes of text", maxStateKey))
		return
	}
	val, err := ex.rt.GetString(key)
	switch {
	case errors.Is(err, storage.ErrStorageNotFound):
		ex.answer(op.ID, nil)
	case err != nil:
		ex.fail(op.ID, opErr(`EIO`, "state read failed: %v", err))
	default:
		ex.answerPayload(op.ID, nil, quickjs.Text(val))
	}
}

func (ex *executor) statePut(op *guestOp, payload *quickjs.Part) {
	var key string
	if err := json.Unmarshal(op.Args, &key); err != nil || !validStateKey(key) {
		ex.fail(op.ID, opErr(`EINVAL`, "a state key must be 1 to %d bytes of text", maxStateKey))
		return
	}
	var val []byte
	if payload != nil {
		val = payload.Data
	}
	if len(val) > maxStateValue {
		ex.fail(op.ID, opErr(`ETOOBIG`, "state value is %d bytes, the limit is %d", len(val), maxStateValue))
		return
	}
	if err := ex.rt.PutString(key, string(val)); err != nil {
		ex.fail(op.ID, opErr(`EIO`, "state write failed: %v", err))
		return
	}
	ex.answer(op.ID, nil)
}

func validStateKey(k string) bool {
	return k != `` && len(k) <= maxStateKey && utf8.ValidString(k) && !strings.ContainsRune(k, 0)
}

func (ex *executor) log(op *guestOp) {
	if ex.logs >= maxLogsPerPoll {
		ex.droppedLogs++
		return
	}
	var args struct {
		level  string
		msg    string
		fields map[string]string
	}
	var raw [3]json.RawMessage
	if json.Unmarshal(op.Args, &raw) != nil || json.Unmarshal(raw[0], &args.level) != nil ||
		json.Unmarshal(raw[1], &args.msg) != nil {
		return // a log line that cannot be read is not worth abandoning a poll over
	}
	json.Unmarshal(raw[2], &args.fields)
	ex.logs++
	sds := make([]rfc5424.SDParam, 0, min(len(args.fields), maxLogFields))
	for k, v := range args.fields {
		if len(sds) == maxLogFields {
			break
		}
		sds = append(sds, log.KV(logFieldName(k), clipText(v, maxLogFieldVal)))
	}
	msg := clipText(args.msg, maxLogMessage)
	switch args.level {
	case `debug`:
		ex.rt.Debug(msg, sds...)
	case `warn`:
		ex.rt.Warn(msg, sds...)
	case `error`:
		ex.rt.Error(msg, sds...)
	default:
		ex.rt.Info(msg, sds...)
	}
}

func (ex *executor) status(op *guestOp) {
	var args [2]string
	if json.Unmarshal(op.Args, &args) != nil {
		return
	}
	msg := clipText(args[1], maxStatusText)
	switch args[0] {
	case `error`:
		if msg == `` {
			ex.rt.ClearError()
		} else {
			ex.rt.SetError(errors.New(msg))
		}
	case `warn`:
		ex.rt.SetWarn(msg) // an empty warning clears it
	}
}

// logFieldName makes a plugin's field name fit for a structured data parameter, which
// allows printable ASCII without a few separators and no more than 32 characters.
func logFieldName(k string) string {
	b := make([]byte, 0, maxLogFieldName)
	for i := 0; i < len(k) && len(b) < maxLogFieldName; i++ {
		c := k[i]
		if c <= ' ' || c > '~' || c == '=' || c == ']' || c == '"' {
			c = '_'
		}
		b = append(b, c)
	}
	if len(b) == 0 {
		return `field`
	}
	return string(b)
}

// clipText cuts text a plugin supplied down to a length and to valid UTF-8, and takes out
// the line breaks that would let it forge a second log line.
func clipText(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	s = strings.ToValidUTF8(s, `?`)
	if strings.ContainsAny(s, "\r\n\x00") {
		s = strings.NewReplacer("\r", ` `, "\n", ` `, "\x00", ` `).Replace(s)
	}
	return s
}
