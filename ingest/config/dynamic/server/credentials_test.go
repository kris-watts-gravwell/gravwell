/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
)

// These tests run the API the way a webserver does: behind the real rpc server, with
// ingesters that dial it holding credentials an authority issued.  The sessions the API
// is handed are therefore real ones, carrying the credential their certificate proved,
// which is the only way to get one: nothing outside rpc can make a Session say it
// belongs to a credential.
//
// What backs the API is two small fakes, a store and a set of credential records the
// test edits the way an operator revoking a credential would.

// --- the fakes ------------------------------------------------------------------------

// memStore is a Store held in maps.  It follows the rules the API leans on, replace rather
// than merge, identity from the caller and records filed by credential and UUID, and makes
// no attempt at the rest of the contract: TestStore is what a real backend answers to.
type memStore struct {
	mtx       sync.Mutex
	kinds     map[IngesterKey][]dynamic.RunnerDefinition
	classes   map[IngesterKey]string
	seen      map[IngesterKey]time.Time
	order     map[IngesterKey]int // which registration came last, without leaning on the clock
	writes    int
	kindErr   error // when set, every Kind lookup fails with it
	statuses  map[IngesterKey][]dynamic.RunnerStatus
	runners   map[uuid.UUID]dynamic.RunnerDefinition
	forgotten []uuid.UUID // every UUID ForgetIngester was asked about, in order
	dropped   []uuid.UUID // every credential ForgetCredential was asked about, in order
}

var _ Store = (*memStore)(nil)

func newMemStore() *memStore {
	return &memStore{
		kinds:    map[IngesterKey][]dynamic.RunnerDefinition{},
		classes:  map[IngesterKey]string{},
		seen:     map[IngesterKey]time.Time{},
		order:    map[IngesterKey]int{},
		statuses: map[IngesterKey][]dynamic.RunnerStatus{},
		runners:  map[uuid.UUID]dynamic.RunnerDefinition{},
	}
}

func (m *memStore) ReplaceKinds(key IngesterKey, class string, kinds []dynamic.RunnerDefinition) error {
	if err := key.Check(); err != nil {
		return err
	}
	set := make([]dynamic.RunnerDefinition, 0, len(kinds))
	for _, k := range kinds {
		nk, err := NormalizeKind(k)
		if err != nil {
			return err
		}
		set = append(set, nk)
	}
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.kinds[key], m.classes[key], m.seen[key] = set, class, time.Now()
	m.writes++
	m.order[key] = m.writes
	return nil
}

func (m *memStore) ReplaceStatuses(key IngesterKey, statuses []dynamic.RunnerStatus) error {
	if err := key.Check(); err != nil {
		return err
	}
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.statuses[key] = slices.Clone(statuses)
	return nil
}

func (m *memStore) IngesterKinds(key IngesterKey) ([]dynamic.RunnerDefinition, error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	return slices.Clone(m.kinds[key]), nil
}

func (m *memStore) Runners() (r []dynamic.RunnerDefinition, err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for _, rd := range m.runners {
		r = append(r, rd)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Name < r[j].Name })
	return
}

// catalogLocked is one definition for each kind under each credential, the most recently
// registered of them, by kind and then credential.
func (m *memStore) catalogLocked() (r []dynamic.RunnerDefinition) {
	type slot struct {
		kind       string
		credential uuid.UUID
	}
	best := map[slot]dynamic.RunnerDefinition{}
	at := map[slot]int{}
	for key, set := range m.kinds {
		for _, k := range set {
			sl := slot{kind: k.Kind, credential: key.Credential}
			if _, ok := best[sl]; ok && m.order[key] < at[sl] {
				continue
			}
			k.CredentialID = key.Credential
			best[sl], at[sl] = k, m.order[key]
		}
	}
	for _, k := range best {
		r = append(r, k)
	}
	sort.Slice(r, func(i, j int) bool {
		if r[i].Kind != r[j].Kind {
			return r[i].Kind < r[j].Kind
		}
		return r[i].CredentialID.String() < r[j].CredentialID.String()
	})
	return
}

func (m *memStore) Kinds() (r []dynamic.RunnerDefinition, err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	return m.catalogLocked(), nil
}

func (m *memStore) Kind(kind string, credential uuid.UUID) (dynamic.RunnerDefinition, error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	if m.kindErr != nil {
		return dynamic.RunnerDefinition{}, m.kindErr
	}
	for _, k := range m.catalogLocked() {
		if k.Kind == kind && k.CredentialID == credential && credential != uuid.Nil() {
			return k, nil
		}
	}
	return dynamic.RunnerDefinition{}, fmt.Errorf("kind %q under credential %v %w", kind, credential, ErrNotFound)
}

// failKinds makes every Kind lookup fail, the way a registry that is down does.
func (m *memStore) failKinds(err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.kindErr = err
}

func (m *memStore) Ingesters() (r []Ingester, err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for key, set := range m.kinds {
		ing := Ingester{UUID: key.UUID, Credential: key.Credential, Class: m.classes[key], LastSeen: m.seen[key]}
		for _, k := range set {
			ing.Kinds = append(ing.Kinds, k.Kind)
		}
		r = append(r, ing)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].LastSeen.After(r[j].LastSeen) })
	return
}

func (m *memStore) KindIngesters(kind string) (r []Ingester, err error) {
	all, _ := m.Ingesters()
	for _, ing := range all {
		if slices.Contains(ing.Kinds, kind) {
			r = append(r, ing)
		}
	}
	return
}

func (m *memStore) Classes() (r []string, err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for _, c := range m.classes {
		if c != `` && !slices.Contains(r, c) {
			r = append(r, c)
		}
	}
	sort.Strings(r)
	return
}

// dropLocked removes every record the filter picks and reports whether any of them held
// a registration.  Statuses are checked on their own: a record can have reported without
// having registered.
func (m *memStore) dropLocked(pick func(IngesterKey) bool) (any bool) {
	for key := range m.kinds {
		if pick(key) {
			any = true
			delete(m.kinds, key)
			delete(m.classes, key)
			delete(m.seen, key)
			delete(m.order, key)
		}
	}
	for key := range m.statuses {
		if pick(key) {
			delete(m.statuses, key)
		}
	}
	return
}

func (m *memStore) ForgetIngester(id uuid.UUID) error {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.forgotten = append(m.forgotten, id)
	if !m.dropLocked(func(k IngesterKey) bool { return k.UUID == id }) {
		return fmt.Errorf("ingester %v %w", id, ErrNotFound)
	}
	return nil
}

func (m *memStore) ForgetCredential(credential uuid.UUID) error {
	if credential == uuid.Nil() {
		return errors.New("nil credential")
	}
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.dropped = append(m.dropped, credential)
	m.dropLocked(func(k IngesterKey) bool { return k.Credential == credential })
	return nil
}

func (m *memStore) Runner(id uuid.UUID) (dynamic.RunnerDefinition, error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	rd, ok := m.runners[id]
	if !ok {
		return rd, fmt.Errorf("runner %v %w", id, ErrNotFound)
	}
	return rd, nil
}

func (m *memStore) PutRunner(rd dynamic.RunnerDefinition) error {
	if rd.Kind == `` || rd.Name == `` || rd.UUID == uuid.Nil() {
		return errors.New("a runner needs a kind, a name and a UUID")
	}
	rd.Metadata, rd.Singleton = nil, false
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.runners[rd.UUID] = rd
	return nil
}

func (m *memStore) DeleteRunner(id uuid.UUID) error {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	if _, ok := m.runners[id]; !ok {
		return fmt.Errorf("runner %v %w", id, ErrNotFound)
	}
	delete(m.runners, id)
	for key, set := range m.statuses {
		m.statuses[key] = slices.DeleteFunc(set, func(rs dynamic.RunnerStatus) bool { return rs.UUID == id })
	}
	return nil
}

func (m *memStore) Statuses() (r []StatusRow, err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for key, set := range m.statuses {
		for _, rs := range set {
			r = append(r, StatusRow{Runner: rs.UUID, Ingester: key.UUID, Credential: key.Credential,
				Kind: rs.Kind, Name: rs.Name, Error: rs.Error})
		}
	}
	return
}

func (m *memStore) RunnerStatuses(id uuid.UUID) (r []StatusRow, err error) {
	all, _ := m.Statuses()
	for _, row := range all {
		if row.Runner == id {
			r = append(r, row)
		}
	}
	return
}

// reported is the runners one record's stored report covers, in the order it gave them.
func (m *memStore) reported(key IngesterKey) (r []uuid.UUID) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for _, rs := range m.statuses[key] {
		r = append(r, rs.UUID)
	}
	return
}

// kindsOf is the kinds held for one record.
func (m *memStore) kindsOf(key IngesterKey) (r []string) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	for _, k := range m.kinds[key] {
		r = append(r, k.Kind)
	}
	return
}

func (m *memStore) forgot() []uuid.UUID {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	return slices.Clone(m.forgotten)
}

func (m *memStore) forgotCredentials() []uuid.UUID {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	return slices.Clone(m.dropped)
}

// memCredentials is the credential records, which a test edits the way an operator
// withdrawing a credential would, and can make fail the way a database does.
type memCredentials struct {
	mtx   sync.Mutex
	state map[uuid.UUID]CredentialState
	err   error // when set, every lookup fails with it
}

var _ CredentialStore = (*memCredentials)(nil)

func newMemCredentials() *memCredentials {
	return &memCredentials{state: map[uuid.UUID]CredentialState{}}
}

func (m *memCredentials) Credential(id uuid.UUID) (CredentialState, error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	if m.err != nil {
		return CredentialState{}, m.err
	}
	st, ok := m.state[id]
	if !ok {
		return st, fmt.Errorf("credential %v %w", id, ErrNotFound)
	}
	return st, nil
}

func (m *memCredentials) set(id uuid.UUID, st CredentialState) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.state[id] = st
}

func (m *memCredentials) remove(id uuid.UUID) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	delete(m.state, id)
}

func (m *memCredentials) revoke(id uuid.UUID) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	st := m.state[id]
	st.Revoked = true
	m.state[id] = st
}

func (m *memCredentials) fail(err error) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.err = err
}

// --- the harness ----------------------------------------------------------------------

const (
	testWait = 15 * time.Second

	// methodOwnStatuses is registered beside the protocol's own methods so a test can
	// ask ownStatuses about a real session directly, and see the count it reports.
	methodOwnStatuses = `test.ownStatuses`

	// methodProbe runs harness.probe on a real session's handler context, for a test that
	// needs to be inside a call when something happens.
	methodProbe = `test.probe`
)

// ownResult is what methodOwnStatuses answers with.
type ownResult struct {
	Kept    []uuid.UUID
	Dropped int
}

// harness is one webserver: an authority, the API over the fakes, and the control route.
type harness struct {
	authority *identity.Authority
	store     *memStore
	creds     *memCredentials
	api       *API
	url       string

	// tracked says the API is given each session the way a webserver gives it, through
	// OnSession.  Without it a session is authenticated and nothing more, which is what
	// a test that drives track itself needs.
	tracked bool
	// sessions is the server's half of every connection, in the order they authenticated
	sessions chan *rpc.Session
	// probe is what methodProbe runs.  Set it before the call that runs it.
	probe func(ctx context.Context) (any, error)
}

func newHarness(t *testing.T, tracked bool) *harness {
	t.Helper()
	h := &harness{
		store:    newMemStore(),
		creds:    newMemCredentials(),
		tracked:  tracked,
		sessions: make(chan *rpc.Session, 64),
	}
	var err error
	if h.authority, err = identity.NewAuthority(); err != nil {
		t.Fatal(err)
	}
	ident, err := h.authority.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	h.api = NewAPI(h.store, nil, WithCredentials(h.creds))
	mux, err := h.api.Mux()
	if err != nil {
		t.Fatal(err)
	}
	if err = mux.Register(methodOwnStatuses, func(ctx context.Context, params json.RawMessage) (any, error) {
		var in []dynamic.RunnerStatus
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, err
		}
		out, dropped, err := h.api.ownStatuses(ctx, in)
		if err != nil {
			return nil, err
		}
		res := ownResult{Kept: []uuid.UUID{}, Dropped: dropped}
		for _, rs := range out {
			res.Kept = append(res.Kept, rs.UUID)
		}
		return res, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = mux.Register(methodProbe, func(ctx context.Context, _ json.RawMessage) (any, error) {
		if h.probe == nil {
			return nil, errors.New("no probe set")
		}
		return h.probe(ctx)
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := rpc.NewServer(rpc.ServerConfig{
		Identity:   ident,
		VerifyPeer: h.api.VerifyPeer,
		Handlers:   mux,
		OnSession: func(s *rpc.Session) {
			h.sessions <- s
			if h.tracked {
				h.api.OnSession(s)
			}
		},
		// every client here comes from the loopback address, and the throttle would
		// hold all but the first of them off for a second
		AuthRateWindow: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	hm := http.NewServeMux()
	hm.Handle(rpc.DefaultPath, srv)
	ts := httptest.NewServer(hm)
	t.Cleanup(ts.Close)
	h.url = ts.URL
	return h
}

// issue generates a credential and records its certificate as the current one, which is
// what a webserver does when an operator creates a credential.
func (h *harness) issue(t *testing.T) (*identity.Credential, uuid.UUID) {
	t.Helper()
	id := uuid.New()
	c := h.reissue(t, id)
	return c, id
}

// reissue generates a new key and certificate for a credential that may already exist,
// and makes it the current one: regenerating.
func (h *harness) reissue(t *testing.T, id uuid.UUID) *identity.Credential {
	t.Helper()
	c := h.unrecorded(t, id)
	h.creds.set(id, CredentialState{Fingerprint: c.Fingerprint()})
	return c
}

// unrecorded issues a certificate from the authority and tells the records nothing.
func (h *harness) unrecorded(t *testing.T, id uuid.UUID) *identity.Credential {
	t.Helper()
	c, err := h.authority.IssueCredential(id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// try dials the control route.  The caller owns the session.
func (h *harness) try(cred *identity.Credential, id uuid.UUID, class string, handlers *rpc.Mux) (*rpc.Session, error) {
	ctx, cf := context.WithTimeout(context.Background(), testWait)
	defer cf()
	return rpc.Dial(ctx, rpc.ClientConfig{
		Webserver:  h.url,
		Credential: cred,
		ID:         id,
		Class:      class,
		Handlers:   handlers,
	})
}

// dial connects an ingester and returns both halves of its session: the client's, which
// makes calls, and the server's, which is what the API holds.
func (h *harness) dial(t *testing.T, cred *identity.Credential, id uuid.UUID, class string, handlers *rpc.Mux) (cli, srv *rpc.Session) {
	t.Helper()
	cli, err := h.try(cred, id, class, handlers)
	if err != nil {
		t.Fatalf("failed to connect ingester %v: %v", id, err)
	}
	t.Cleanup(func() { cli.Close() })
	select {
	case srv = <-h.sessions:
	case <-time.After(testWait):
		t.Fatalf("the server never produced a session for ingester %v", id)
	}
	// connections are made one at a time, so this is the one just dialed.  Anything
	// else means a session exists that no test asked for.
	if srv.ID() != id {
		t.Fatalf("the server's session is for %v, the ingester dialed as %v", srv.ID(), id)
	}
	if h.tracked {
		waitFor(t, `the session to be tracked`, func() bool { return h.holds(srv) })
	}
	return
}

// holds reports whether the API is tracking exactly this session.
func (h *harness) holds(s *rpc.Session) bool {
	return slices.Contains(h.api.Connected(), s)
}

// connected is the tracked sessions as a set.
func (h *harness) connected() map[*rpc.Session]bool {
	r := map[*rpc.Session]bool{}
	for _, s := range h.api.Connected() {
		r[s] = true
	}
	return r
}

// call makes one call with a deadline.
func call(sess *rpc.Session, method string, params, result any) error {
	ctx, cf := context.WithTimeout(context.Background(), testWait)
	defer cf()
	return sess.Call(ctx, method, params, result)
}

// mustCall is call for one that has to work.
func mustCall(t *testing.T, sess *rpc.Session, method string, params, result any) {
	t.Helper()
	if err := call(sess, method, params, result); err != nil {
		t.Fatalf("%s failed: %v", method, err)
	}
}

// register declares kinds for the ingester behind a session.
func register(t *testing.T, sess *rpc.Session, kinds ...string) {
	t.Helper()
	var req dynamic.RegisterKindsRequest
	for _, k := range kinds {
		req.Kinds = append(req.Kinds, kindDef(k))
	}
	mustCall(t, sess, dynamic.MethodRegisterKinds, req, nil)
}

// runnerNames is what an ingester is handed when it polls for every kind the tests use.
func runnerNames(cli *rpc.Session) (names []string, err error) {
	var set dynamic.RunnerSet
	if err = call(cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`, `wiz`}}, &set); err != nil {
		return
	}
	for _, rd := range set.Runners {
		names = append(names, rd.Name)
	}
	return
}

// isClosed reports whether a session has ended.
func isClosed(s *rpc.Session) bool {
	select {
	case <-s.Done():
		return true
	default:
		return false
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// alive requires that a session still answers, which is a stronger statement than its
// Done channel not having closed yet.
func alive(t *testing.T, what string, cli *rpc.Session) {
	t.Helper()
	ctx, cf := context.WithTimeout(context.Background(), testWait)
	defer cf()
	if err := cli.Ping(ctx); err != nil {
		t.Errorf("%s is no longer connected: %v", what, err)
	}
}

// boundRunner stores a runner bound to a credential and returns it.
func (h *harness) boundRunner(t *testing.T, kind, name string, cred uuid.UUID, a *dynamic.Assignment) dynamic.RunnerDefinition {
	t.Helper()
	rd := runnerDef(kind, name, uuid.New())
	rd.CredentialID, rd.Assigned = cred, a
	if err := h.store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}
	return rd
}

// --- which credentials are accepted ---------------------------------------------------

// TestVerifyPeer covers the one rule every path asks, at the door: a certificate that is
// genuine is accepted only while it is the current one for its credential and that
// credential has not been withdrawn.
func TestVerifyPeer(t *testing.T) {
	a, err := identity.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	old, err := a.IssueCredential(id)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := a.IssueCredential(id) // the same credential, regenerated
	if err != nil {
		t.Fatal(err)
	}
	if old.Fingerprint() == cur.Fingerprint() || cur.Fingerprint() == `` {
		t.Fatal("regenerating did not change the fingerprint, nothing below could tell the two apart")
	}
	down := errors.New("the registry is not answering")

	for _, tc := range []struct {
		name string
		// held is the record for the credential, nil when there is none
		held *CredentialState
		// storeErr makes the lookup itself fail
		storeErr error
		// presented is the fingerprint of the certificate the peer proved
		presented string
		ok        bool
	}{
		{name: `the current certificate`, held: &CredentialState{Fingerprint: cur.Fingerprint()}, presented: cur.Fingerprint(), ok: true},
		{name: `a credential nothing is known about`, presented: cur.Fingerprint()},
		{name: `a revoked credential`, held: &CredentialState{Fingerprint: cur.Fingerprint(), Revoked: true}, presented: cur.Fingerprint()},
		{name: `the certificate from before it was regenerated`, held: &CredentialState{Fingerprint: cur.Fingerprint()}, presented: old.Fingerprint()},
		{name: `a revoked credential and an old certificate`, held: &CredentialState{Fingerprint: cur.Fingerprint(), Revoked: true}, presented: old.Fingerprint()},
		{name: `a record that holds no fingerprint`, held: &CredentialState{}, presented: cur.Fingerprint()},
		// two empty strings are equal, and must not be a match
		{name: `a record that holds no fingerprint and a peer that has none`, held: &CredentialState{}, presented: ``},
		{name: `a peer with no fingerprint`, held: &CredentialState{Fingerprint: cur.Fingerprint()}, presented: ``},
		// the record says yes and the store cannot be asked: that is not a yes
		{name: `a store that cannot answer`, held: &CredentialState{Fingerprint: cur.Fingerprint()}, storeErr: down, presented: cur.Fingerprint()},
		{name: `a store that cannot answer about a credential it does not hold`, storeErr: down, presented: cur.Fingerprint()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creds := newMemCredentials()
			if tc.held != nil {
				creds.set(id, *tc.held)
			}
			creds.fail(tc.storeErr)
			api := NewAPI(newMemStore(), nil, WithCredentials(creds))
			peer := rpc.Peer{ID: uuid.New(), Class: `edge`, Credential: id, Certificate: cur.Certificate, Fingerprint: tc.presented}

			err := api.VerifyPeer(peer)
			if tc.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
			} else {
				if err == nil {
					t.Fatal("accepted")
				}
				if !errors.Is(err, ErrCredentialNotCurrent) {
					t.Errorf("refused with %v, which is not ErrCredentialNotCurrent", err)
				}
				if tc.storeErr != nil && !errors.Is(err, tc.storeErr) {
					t.Errorf("the refusal %v does not carry what the store said", err)
				}
			}
			// the handshake, the calls, the pushes and the sweep all ask the same rule
			if cerr := api.credentialCurrent(id, tc.presented); (cerr == nil) != tc.ok {
				t.Errorf("credentialCurrent says %v where VerifyPeer says %v", cerr, err)
			}
		})
	}

	t.Run(`with no credential records everything genuine is accepted`, func(t *testing.T) {
		// documented on WithCredentials: an API that was not told which credentials are
		// current cannot refuse any, and it must not start refusing all of them either
		api := NewAPI(newMemStore(), nil)
		for name, peer := range map[string]rpc.Peer{
			`a current certificate`:   {Credential: id, Fingerprint: cur.Fingerprint()},
			`an old certificate`:      {Credential: id, Fingerprint: old.Fingerprint()},
			`an unheard of one`:       {Credential: uuid.New(), Fingerprint: cur.Fingerprint()},
			`one with no fingerprint`: {Credential: id},
		} {
			if err := api.VerifyPeer(peer); err != nil {
				t.Errorf("%s was refused with nothing to refuse it on: %v", name, err)
			}
		}
	})
}

// TestVerifyPeerDecidesWhoConnects is the same rule where it is enforced, at the
// handshake of a real server that was given API.VerifyPeer.
func TestVerifyPeerDecidesWhoConnects(t *testing.T) {
	h := newHarness(t, true)

	refused := func(t *testing.T, what string, cred *identity.Credential) {
		t.Helper()
		s, err := h.try(cred, uuid.New(), ``, nil)
		if s != nil {
			s.Close()
		}
		if err == nil {
			t.Fatalf("%s connected", what)
		}
		if !errors.Is(err, rpc.ErrAuthFailed) {
			t.Errorf("%s was turned away with %v, want %v", what, err, rpc.ErrAuthFailed)
		}
		// the peer is told that it failed and nothing about why
		if errors.Is(err, ErrCredentialNotCurrent) {
			t.Errorf("%s was told why it was refused: %v", what, err)
		}
	}

	cred, id := h.issue(t)
	cli, _ := h.dial(t, cred, uuid.New(), ``, nil)
	alive(t, `an ingester holding the current certificate`, cli)

	// regenerated: the file handed out before stops working and the new one works
	regenerated := h.reissue(t, id)
	refused(t, `the certificate from before the credential was regenerated`, cred)
	cli, _ = h.dial(t, regenerated, uuid.New(), ``, nil)
	alive(t, `an ingester holding the regenerated certificate`, cli)

	// revoked: nothing gets in on it
	h.creds.revoke(id)
	refused(t, `a revoked credential`, regenerated)

	// deleted: its certificate still verifies against the authority, forever, and it is
	// only the records that say it is no longer welcome
	gone, goneID := h.issue(t)
	h.creds.remove(goneID)
	refused(t, `a deleted credential`, gone)

	// issued by the authority and never recorded
	refused(t, `a credential the records never held`, h.unrecorded(t, uuid.New()))

	// the store is down: a credential that was good a moment ago is not let in on the
	// strength of nobody having said otherwise
	fine, _ := h.issue(t)
	h.creds.fail(errors.New("the registry is not answering"))
	refused(t, `a credential the store could not be asked about`, fine)
	h.creds.fail(nil)
	cli, _ = h.dial(t, fine, uuid.New(), ``, nil)
	alive(t, `the same credential once the store answers again`, cli)
}

// TestWithdrawnCredentialEndsASessionAtItsNextCall covers a session that was let in while
// its credential was good.  Withdrawing the credential ends it at the next thing it asks
// for, and that call changes nothing.
func TestWithdrawnCredentialEndsASessionAtItsNextCall(t *testing.T) {
	for _, tc := range []struct {
		method string
		params any
	}{
		{dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{kindDef(`wiz`)}}},
		{dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}},
		{dynamic.MethodReportStatus, dynamic.ReportStatusRequest{Statuses: []dynamic.RunnerStatus{{UUID: uuid.New(), Kind: `okta`, Name: `n`, Error: `planted`}}}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			h := newHarness(t, true)
			cred, credID := h.issue(t)
			ingester := uuid.New()
			h.boundRunner(t, `okta`, `mine`, credID, nil)
			cli, srv := h.dial(t, cred, ingester, ``, nil)
			register(t, cli, `okta`)

			// the premise: while the credential is good this very call works
			var set dynamic.RunnerSet
			mustCall(t, cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}, &set)
			if len(set.Runners) != 1 {
				t.Fatalf("a good session was handed %d runners, want 1", len(set.Runners))
			}

			h.creds.revoke(credID)

			var got dynamic.RunnerSet
			if err := call(cli, tc.method, tc.params, &got); err == nil {
				t.Fatal("a call on a revoked credential was answered")
			}
			if len(got.Runners) != 0 {
				t.Errorf("a revoked credential was handed %d runners", len(got.Runners))
			}
			waitFor(t, `the session on the revoked credential to be closed`, func() bool { return isClosed(srv) })
			waitFor(t, `the ingester to see its session end`, func() bool { return isClosed(cli) })
			// and nothing it sent was written
			key := IngesterKey{UUID: ingester, Credential: credID}
			if kinds := h.store.kindsOf(key); !slices.Equal(kinds, []string{`okta`}) {
				t.Errorf("the registration became %v after the credential was revoked", kinds)
			}
			if rep := h.store.reported(key); len(rep) != 0 {
				t.Errorf("a status report was recorded after the credential was revoked: %v", rep)
			}
		})
	}
}

// --- what a session may report --------------------------------------------------------

// TestOwnStatuses covers what a session may say about runners.  The UUID it reports
// under is only a statement, so without this any holder of one credential could plant a
// failure against a runner that belongs to another.
func TestOwnStatuses(t *testing.T) {
	h := newHarness(t, true)
	mine, mineID := h.issue(t)
	theirs, theirsID := h.issue(t)

	own1 := h.boundRunner(t, `okta`, `own-1`, mineID, nil).UUID
	own2 := h.boundRunner(t, `okta`, `own-2`, mineID, nil).UUID
	foreign1 := h.boundRunner(t, `okta`, `foreign-1`, theirsID, nil).UUID
	foreign2 := h.boundRunner(t, `okta`, `foreign-2`, theirsID, nil).UUID
	// runners this server holds no definition for, which is how an orphan is noticed
	unknown1, unknown2 := uuid.New(), uuid.New()

	ingester := uuid.New()
	cli, _ := h.dial(t, mine, ingester, ``, nil)
	// a second ingester on the other credential, to see the rule from the other side
	other := uuid.New()
	otherCli, _ := h.dial(t, theirs, other, ``, nil)
	mineKey := IngesterKey{UUID: ingester, Credential: mineID}
	theirsKey := IngesterKey{UUID: other, Credential: theirsID}

	statuses := func(ids []uuid.UUID) (r []dynamic.RunnerStatus) {
		for _, id := range ids {
			r = append(r, dynamic.RunnerStatus{UUID: id, Kind: `okta`, Name: `n`, Error: `planted`})
		}
		return
	}

	for _, tc := range []struct {
		name    string
		cli     *rpc.Session
		who     IngesterKey
		in      []uuid.UUID
		keep    []uuid.UUID
		dropped int
	}{
		{`a runner bound to another credential`, cli, mineKey, []uuid.UUID{foreign1}, nil, 1},
		{`every runner bound to another credential`, cli, mineKey, []uuid.UUID{foreign1, foreign2}, nil, 2},
		{`a runner nothing is known about`, cli, mineKey, []uuid.UUID{unknown1}, []uuid.UUID{unknown1}, 0},
		{`a runner bound to its own credential`, cli, mineKey, []uuid.UUID{own1}, []uuid.UUID{own1}, 0},
		{`a mix, in the order it was given`, cli, mineKey,
			[]uuid.UUID{own1, foreign1, unknown1, foreign2, own2, unknown2},
			[]uuid.UUID{own1, unknown1, own2, unknown2}, 2},
		{`nothing at all`, cli, mineKey, nil, nil, 0},
		// and what is foreign to one credential is its own to the other
		{`the other credential, about its own runner`, otherCli, theirsKey, []uuid.UUID{foreign1}, []uuid.UUID{foreign1}, 0},
		{`the other credential, about ours`, otherCli, theirsKey, []uuid.UUID{own1, foreign2, own2}, []uuid.UUID{foreign2}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := statuses(tc.in)

			// asked directly, on the session's own context
			var res ownResult
			mustCall(t, tc.cli, methodOwnStatuses, in, &res)
			if !slices.Equal(res.Kept, tc.keep) {
				t.Errorf("ownStatuses kept %v, want %v", res.Kept, tc.keep)
			}
			if res.Dropped != tc.dropped {
				t.Errorf("ownStatuses dropped %d, want %d", res.Dropped, tc.dropped)
			}

			// and through the method an ingester calls, where what counts is what is
			// recorded.  The report is the ingester's complete set, so the store holds
			// exactly what this one report was allowed to say.
			mustCall(t, tc.cli, dynamic.MethodReportStatus, dynamic.ReportStatusRequest{Statuses: in}, nil)
			if got := h.store.reported(tc.who); !slices.Equal(got, tc.keep) {
				t.Errorf("the store recorded statuses for %v, want %v", got, tc.keep)
			}
		})
	}

	// no report from either session ever put a row against a runner of the other's
	rows, err := h.store.Statuses()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		foreignToMine := row.Ingester == ingester && (row.Runner == foreign1 || row.Runner == foreign2)
		foreignToTheirs := row.Ingester == other && (row.Runner == own1 || row.Runner == own2)
		if foreignToMine || foreignToTheirs {
			t.Errorf("ingester %v has a status recorded against runner %v, which is bound to another credential", row.Ingester, row.Runner)
		}
	}
}

// --- which sessions are held ----------------------------------------------------------

// TestSessionsAreTrackedByCredentialAndUUID covers what a tracked session is filed under.
// A UUID is only what some holder of a credential states, so two sessions that state the
// same one on different credentials are two ingesters as far as tracking goes, and only
// within a credential does a newer session replace an older one.
func TestSessionsAreTrackedByCredentialAndUUID(t *testing.T) {
	h := newHarness(t, false) // nothing tracks a session here but the calls below
	credA, _ := h.issue(t)
	credB, _ := h.issue(t)
	id := uuid.New()

	requireSet := func(what string, want ...*rpc.Session) {
		t.Helper()
		got := h.connected()
		if len(got) != len(want) {
			t.Fatalf("%s: %d sessions are tracked, want %d", what, len(got), len(want))
		}
		for _, s := range want {
			if !got[s] {
				t.Fatalf("%s: the session for %v on credential %v is not tracked", what, s.ID(), s.Credential())
			}
		}
	}

	_, a1 := h.dial(t, credA, id, ``, nil)
	_, b1 := h.dial(t, credB, id, ``, nil)
	if a1.ID() != b1.ID() || a1.Credential() == b1.Credential() {
		t.Fatal("the two sessions are not one UUID on two credentials, nothing below proves anything")
	}

	if first, ok := h.api.track(a1); !first || !ok {
		t.Fatalf("tracking the first session: first=%v ok=%v", first, ok)
	}
	// the same UUID, stated on another credential, and newer: it must not replace a1
	if !b1.NewerThan(a1) {
		t.Fatal("the session on the second credential is not the newer one")
	}
	if first, ok := h.api.track(b1); !first || !ok {
		t.Fatalf("tracking the same UUID on another credential: first=%v ok=%v", first, ok)
	}
	if isClosed(a1) {
		t.Fatal("a session was closed because another credential stated its UUID")
	}
	if isClosed(b1) {
		t.Fatal("a session was refused because its UUID is in use on another credential")
	}
	requireSet(`one UUID on two credentials`, a1, b1)

	// on the same credential the newer session replaces the older, and closes it
	_, a2 := h.dial(t, credA, id, ``, nil)
	if !a2.NewerThan(a1) {
		t.Fatal("the reconnect is not newer than the session it replaces")
	}
	if first, ok := h.api.track(a2); !first || !ok {
		t.Fatalf("tracking a reconnect: first=%v ok=%v", first, ok)
	}
	if !isClosed(a1) {
		t.Error("the older session on the same credential was left open, both would be handed a singleton")
	}
	if isClosed(a2) || isClosed(b1) {
		t.Fatal("replacing a session closed something other than the one it replaced")
	}
	requireSet(`after a reconnect on one credential`, a2, b1)

	// the replaced one turning up again is refused and displaces nothing
	if first, ok := h.api.track(a1); first || ok {
		t.Errorf("a replaced session was tracked again: first=%v ok=%v", first, ok)
	}
	requireSet(`after the replaced session tried again`, a2, b1)
	// and letting go of it does not let go of its replacement
	h.api.untrack(a1)
	requireSet(`after the replaced session was dropped`, a2, b1)

	// tracking what is already tracked changes nothing
	if first, ok := h.api.track(a2); first || !ok {
		t.Errorf("tracking the tracked session again: first=%v ok=%v", first, ok)
	}
	if isClosed(a2) {
		t.Error("tracking the tracked session again closed it")
	}

	// arrival order says nothing: of two on one credential the newer wins even when the
	// older reaches track second, and the other credential is still left alone
	_, b2 := h.dial(t, credB, id, ``, nil)
	if first, ok := h.api.track(b2); !first || !ok {
		t.Fatalf("tracking the newer session first: first=%v ok=%v", first, ok)
	}
	if !isClosed(b1) {
		t.Error("the older session on the second credential was left open")
	}
	_, a3 := h.dial(t, credA, id, ``, nil)
	_, a4 := h.dial(t, credA, id, ``, nil)
	if first, ok := h.api.track(a4); !first || !ok {
		t.Fatalf("tracking the newer of two: first=%v ok=%v", first, ok)
	}
	if first, ok := h.api.track(a3); first || ok {
		t.Errorf("an older session displaced a newer one by arriving later: first=%v ok=%v", first, ok)
	}
	if !isClosed(a3) {
		t.Error("the older session that lost was left open")
	}
	if isClosed(a4) || isClosed(b2) {
		t.Fatal("the sessions that should be tracked were closed")
	}
	requireSet(`in the end`, a4, b2)
}

// TestAStatedUUIDCannotCloseAnotherCredentialsSession is the attack the session key
// exists for, run the way it would be: the webserver tracks sessions through OnSession
// and both ingesters make their ordinary calls.
func TestAStatedUUIDCannotCloseAnotherCredentialsSession(t *testing.T) {
	h := newHarness(t, true)
	credA, credAID := h.issue(t)
	credB, _ := h.issue(t)
	id := uuid.New()
	h.boundRunner(t, `okta`, `for-a`, credAID, &dynamic.Assignment{UUIDs: []uuid.UUID{id}})

	list := func(cli *rpc.Session) (names []string, err error) {
		var set dynamic.RunnerSet
		if err = call(cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}, &set); err != nil {
			return
		}
		for _, rd := range set.Runners {
			names = append(names, rd.Name)
		}
		return
	}

	victim, victimSrv := h.dial(t, credA, id, ``, nil)
	register(t, victim, `okta`)

	// a holder of another credential states the victim's UUID and does everything an
	// ingester does
	intruder, intruderSrv := h.dial(t, credB, id, ``, nil)
	register(t, intruder, `okta`)
	if names, err := list(intruder); err != nil {
		t.Fatalf("the session on the other credential was refused: %v", err)
	} else if len(names) != 0 {
		t.Errorf("stating another ingester's UUID was handed its runners: %v", names)
	}

	if isClosed(victimSrv) {
		t.Fatal("stating an ingester's UUID on another credential closed its session")
	}
	// and it is not merely open, it is still the session its calls are answered on
	if names, err := list(victim); err != nil {
		t.Fatalf("the ingester was refused after another credential stated its UUID: %v", err)
	} else if !slices.Equal(names, []string{`for-a`}) {
		t.Errorf("the ingester is handed %v, want its own runner", names)
	}
	if !h.holds(victimSrv) || !h.holds(intruderSrv) {
		t.Error("both sessions should be tracked, each under its own credential")
	}

	// the same thing from a holder of the victim's own credential is a reconnect
	again, againSrv := h.dial(t, credA, id, ``, nil)
	waitFor(t, `the replaced session to be closed`, func() bool { return isClosed(victimSrv) })
	if _, err := list(victim); err == nil {
		t.Error("a session replaced by a newer one on its own credential is still answered")
	}
	if names, err := list(again); err != nil {
		t.Fatal(err)
	} else if !slices.Equal(names, []string{`for-a`}) {
		t.Errorf("the reconnected ingester is handed %v, want its own runner", names)
	}
	if isClosed(intruderSrv) || !h.holds(againSrv) {
		t.Error("a reconnect on one credential disturbed the session on the other")
	}
}

// TestForgetIngesterRefusesAConnectedUUID covers the guard on forgetting.  Forgetting
// covers a UUID's record under every credential, so a session stating that UUID blocks it
// whichever credential the session is on.
func TestForgetIngesterRefusesAConnectedUUID(t *testing.T) {
	for _, order := range []string{`the first credential disconnects first`, `the second credential disconnects first`} {
		t.Run(order, func(t *testing.T) {
			h := newHarness(t, true)
			credA, credAID := h.issue(t)
			credB, _ := h.issue(t)
			id := uuid.New()
			keyA := IngesterKey{UUID: id, Credential: credAID}

			cliA, srvA := h.dial(t, credA, id, ``, nil)
			cliB, srvB := h.dial(t, credB, id, ``, nil)
			// somebody else entirely, connected throughout
			bystander, _ := h.dial(t, credA, uuid.New(), ``, nil)
			register(t, cliA, `okta`)

			refused := func(when string) {
				t.Helper()
				err := h.api.ForgetIngester(id)
				if !errors.Is(err, ErrIngesterConnected) {
					t.Fatalf("%s: ForgetIngester returned %v, want %v", when, err, ErrIngesterConnected)
				}
				if got := h.store.forgot(); len(got) != 0 {
					t.Fatalf("%s: the store was told to forget %v", when, got)
				}
				if kinds := h.store.kindsOf(keyA); !slices.Equal(kinds, []string{`okta`}) {
					t.Fatalf("%s: the registration became %v", when, kinds)
				}
			}
			refused(`with the UUID connected on two credentials`)

			first, firstSrv, second, secondSrv := cliA, srvA, cliB, srvB
			if order == `the second credential disconnects first` {
				first, firstSrv, second, secondSrv = cliB, srvB, cliA, srvA
			}
			first.Close()
			waitFor(t, `the first session to be dropped`, func() bool { return !h.holds(firstSrv) })
			// one of the two is gone, and the UUID is still connected
			refused(`with the UUID still connected on the other credential`)

			second.Close()
			waitFor(t, `the second session to be dropped`, func() bool { return !h.holds(secondSrv) })
			if err := h.api.ForgetIngester(id); err != nil {
				t.Fatalf("an ingester nobody is connected as could not be forgotten: %v", err)
			}
			if got := h.store.forgot(); !slices.Equal(got, []uuid.UUID{id}) {
				t.Errorf("the store was told to forget %v, want %v", got, id)
			}
			if kinds := h.store.kindsOf(keyA); len(kinds) != 0 {
				t.Errorf("the registration survived being forgotten: %v", kinds)
			}
			// a connected ingester blocks only its own UUID
			alive(t, `the bystander`, bystander)
		})
	}
}

// --- withdrawing a credential ---------------------------------------------------------

// fleet is two ingesters on one credential and one on another, all tracked.
type fleet struct {
	h            *harness
	credA, credB uuid.UUID
	certA, certB *identity.Credential
	a1, a2, b1   *rpc.Session // the server's halves
	cliA1, cliB1 *rpc.Session
}

func newFleet(t *testing.T) (f fleet) {
	t.Helper()
	f.h = newHarness(t, true)
	f.certA, f.credA = f.h.issue(t)
	f.certB, f.credB = f.h.issue(t)
	f.cliA1, f.a1 = f.h.dial(t, f.certA, uuid.New(), ``, nil)
	_, f.a2 = f.h.dial(t, f.certA, uuid.New(), ``, nil)
	f.cliB1, f.b1 = f.h.dial(t, f.certB, uuid.New(), ``, nil)
	return
}

// TestSweepClosesWithdrawnCredentials covers the sessions that sit idle: a credential
// withdrawn through the records, by this webserver or another one sharing them, is
// noticed by the sweep, which closes exactly the sessions on it.
func TestSweepClosesWithdrawnCredentials(t *testing.T) {
	for _, tc := range []struct {
		name     string
		withdraw func(t *testing.T, f fleet)
	}{
		{`revoked`, func(_ *testing.T, f fleet) { f.h.creds.revoke(f.credA) }},
		{`regenerated`, func(t *testing.T, f fleet) { f.h.reissue(t, f.credA) }},
		{`deleted`, func(_ *testing.T, f fleet) { f.h.creds.remove(f.credA) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFleet(t)
			h := f.h

			// nothing has been withdrawn, so there is nothing to close
			if n := h.api.Sweep(); n != 0 {
				t.Fatalf("a sweep with every credential current closed %d sessions", n)
			}
			for _, s := range []*rpc.Session{f.a1, f.a2, f.b1} {
				if isClosed(s) {
					t.Fatal("a sweep with every credential current closed a session")
				}
			}

			tc.withdraw(t, f)

			if n := h.api.Sweep(); n != 2 {
				t.Errorf("the sweep reports closing %d sessions, want the 2 on the withdrawn credential", n)
			}
			if !isClosed(f.a1) || !isClosed(f.a2) {
				t.Error("a session on the withdrawn credential was left open")
			}
			if isClosed(f.b1) {
				t.Fatal("the sweep closed a session on a credential that is still current")
			}
			alive(t, `the ingester on the other credential`, f.cliB1)
			waitFor(t, `the ingester on the withdrawn credential to see its session end`, func() bool { return isClosed(f.cliA1) })

			// once they are gone there is nothing left for a sweep to do
			waitFor(t, `the closed sessions to be dropped`, func() bool { return len(h.api.Connected()) == 1 })
			if !h.holds(f.b1) {
				t.Fatal("the session still tracked is not the one on the current credential")
			}
			if n := h.api.Sweep(); n != 0 {
				t.Errorf("a second sweep closed %d sessions", n)
			}
			if isClosed(f.b1) {
				t.Error("a second sweep closed the session on the current credential")
			}
		})
	}
}

// TestCloseCredential covers ending a credential's sessions at once rather than at the
// next sweep: only that credential's, and the count is how many there were.
func TestCloseCredential(t *testing.T) {
	f := newFleet(t)
	h := f.h

	if n := h.api.CloseCredential(uuid.New()); n != 0 {
		t.Fatalf("closing a credential nobody is connected on closed %d sessions", n)
	}
	if n := h.api.CloseCredential(uuid.Nil()); n != 0 {
		t.Fatalf("closing the nil credential closed %d sessions", n)
	}
	// an ingester's UUID is not a credential, and must not be taken for one
	if n := h.api.CloseCredential(f.a1.ID()); n != 0 {
		t.Fatalf("closing by an ingester's UUID closed %d sessions", n)
	}
	for _, s := range []*rpc.Session{f.a1, f.a2, f.b1} {
		if isClosed(s) {
			t.Fatal("a session was closed by a credential it is not on")
		}
	}

	if n := h.api.CloseCredential(f.credB); n != 1 {
		t.Errorf("closing the second credential reports %d sessions, want 1", n)
	}
	if !isClosed(f.b1) {
		t.Error("the session on the closed credential was left open")
	}
	if isClosed(f.a1) || isClosed(f.a2) {
		t.Fatal("closing one credential closed sessions on another")
	}
	alive(t, `an ingester on the other credential`, f.cliA1)

	if n := h.api.CloseCredential(f.credA); n != 2 {
		t.Errorf("closing the first credential reports %d sessions, want 2", n)
	}
	if !isClosed(f.a1) || !isClosed(f.a2) {
		t.Error("a session on the closed credential was left open")
	}
	waitFor(t, `the closed sessions to be dropped`, func() bool { return len(h.api.Connected()) == 0 })
	if n := h.api.CloseCredential(f.credA); n != 0 {
		t.Errorf("closing a credential with nobody left on it reports %d sessions", n)
	}
}

// TestRunStopsWithItsContext covers the loop a webserver leaves running: it has to end
// when it is told to.
func TestRunStopsWithItsContext(t *testing.T) {
	api := NewAPI(newMemStore(), nil, WithCredentials(newMemCredentials()))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		api.Run(ctx)
	}()
	select {
	case <-done:
		t.Fatal("Run returned while its context was live")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testWait):
		t.Fatal("Run did not return when its context was cancelled")
	}
}

// --- what a credential is handed ------------------------------------------------------

// pushCounter is an ingester's side of a push: it counts the configurations it was sent.
type pushCounter struct {
	applied atomic.Int32
	names   sync.Map
}

func (pc *pushCounter) mux(t *testing.T) *rpc.Mux {
	t.Helper()
	m := rpc.NewMux()
	if err := m.Register(dynamic.MethodApplyConfig, func(_ context.Context, params json.RawMessage) (any, error) {
		var rd dynamic.RunnerDefinition
		if err := json.Unmarshal(params, &rd); err != nil {
			return nil, err
		}
		pc.names.Store(rd.Name, true)
		pc.applied.Add(1)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Register(dynamic.MethodRefresh, func(context.Context, json.RawMessage) (any, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	return m
}

func (pc *pushCounter) got(name string) bool {
	_, ok := pc.names.Load(name)
	return ok
}

// TestDeliveryIsConfinedToACredential covers both ways a configuration reaches an
// ingester, the poll and the push.  Two sessions state the same UUID and class and
// register the same kind, so everything an ingester can say about itself is equal: the
// only thing that differs is the credential each one proved, and that alone decides.
func TestDeliveryIsConfinedToACredential(t *testing.T) {
	h := newHarness(t, true)
	credA, credAID := h.issue(t)
	credB, credBID := h.issue(t)
	id := uuid.New()
	here := &dynamic.Assignment{UUIDs: []uuid.UUID{id}, Classes: []string{`edge`}}

	forA := h.boundRunner(t, `okta`, `for-a`, credAID, nil)
	h.boundRunner(t, `okta`, `for-a-pinned`, credAID, here)
	forB := h.boundRunner(t, `okta`, `for-b-pinned`, credBID, here)
	// bound to nothing, and pinned to this very UUID and class
	unbound := h.boundRunner(t, `okta`, `unbound`, uuid.Nil(), here)

	var pushedA, pushedB pushCounter
	cliA, srvA := h.dial(t, credA, id, `edge`, pushedA.mux(t))
	cliB, _ := h.dial(t, credB, id, `edge`, pushedB.mux(t))
	register(t, cliA, `okta`)
	register(t, cliB, `okta`)

	list := func(cli *rpc.Session, q dynamic.RunnerQuery) (names []string) {
		t.Helper()
		var set dynamic.RunnerSet
		mustCall(t, cli, dynamic.MethodListRunners, q, &set)
		for _, rd := range set.Runners {
			names = append(names, rd.Name)
		}
		sort.Strings(names)
		return
	}
	ask := dynamic.RunnerQuery{Kinds: []string{`okta`}}

	if got := list(cliA, ask); !slices.Equal(got, []string{`for-a`, `for-a-pinned`}) {
		t.Errorf("the session on the first credential was listed %v, want its own two runners", got)
	}
	if got := list(cliB, ask); !slices.Equal(got, []string{`for-b-pinned`}) {
		t.Errorf("the session on the second credential was listed %v, want its own runner", got)
	}
	// the credential is the session's.  One named in the body, like a UUID, class or
	// pool named there, is a claim and is not believed.
	claim := ask
	claim.CredentialID = credAID
	claim.ID, claim.Class, claim.Pools = id, `edge`, []string{`eu`}
	if got := list(cliB, claim); !slices.Equal(got, []string{`for-b-pinned`}) {
		t.Errorf("naming another credential in the query was listed %v, want only its own runner", got)
	}

	// a push goes to the sessions on the runner's credential and no others
	if n, errs := h.api.Push(forA); n != 1 || len(errs) != 0 {
		t.Errorf("pushing the first credential's runner delivered to %d with errors %v, want 1 and none", n, errs)
	}
	if !pushedA.got(`for-a`) {
		t.Error("the ingester the runner is bound to was not sent it")
	}
	if n := pushedB.applied.Load(); n != 0 {
		t.Fatalf("a runner bound to one credential was pushed to a session on another (%d configurations)", n)
	}
	if n, errs := h.api.Push(forB); n != 1 || len(errs) != 0 {
		t.Errorf("pushing the second credential's runner delivered to %d with errors %v, want 1 and none", n, errs)
	}
	if !pushedB.got(`for-b-pinned`) || pushedA.got(`for-b-pinned`) {
		t.Error("the second credential's runner did not go to its own session alone")
	}
	// a runner bound to nothing is pushed to nobody
	if n, _ := h.api.Push(unbound); n != 0 {
		t.Errorf("a runner bound to no credential was delivered to %d ingesters", n)
	}
	if pushedA.got(`unbound`) || pushedB.got(`unbound`) {
		t.Error("a runner bound to no credential was pushed")
	}

	// and nothing is pushed on a credential that has been withdrawn: the session is
	// closed instead
	h.creds.revoke(credAID)
	before := pushedA.applied.Load()
	if n, _ := h.api.Push(forA); n != 0 {
		t.Errorf("a runner was delivered to %d ingesters on a revoked credential", n)
	}
	if pushedA.applied.Load() != before {
		t.Error("a configuration was pushed on a revoked credential")
	}
	if !isClosed(srvA) {
		t.Error("the push left a session on a revoked credential open")
	}
	alive(t, `the ingester on the credential that was not revoked`, cliB)
}

// TestRecordsAreFiledByCredentialAndUUID covers what the store holds for one UUID that
// two credentials state.  Each credential's sessions write their own record, so a holder of
// one credential stating an ingester's UUID can't replace what that ingester registered or
// reported, and the ingester goes on being handed its runners.
func TestRecordsAreFiledByCredentialAndUUID(t *testing.T) {
	h := newHarness(t, true)
	credA, credAID := h.issue(t)
	credB, credBID := h.issue(t)
	id := uuid.New()
	keyA, keyB := IngesterKey{UUID: id, Credential: credAID}, IngesterKey{UUID: id, Credential: credBID}
	mine := h.boundRunner(t, `okta`, `mine`, credAID, nil).UUID

	cliA, srvA := h.dial(t, credA, id, ``, nil)
	register(t, cliA, `okta`)
	mustCall(t, cliA, dynamic.MethodReportStatus, dynamic.ReportStatusRequest{Statuses: []dynamic.RunnerStatus{
		{UUID: mine, Kind: `okta`, Name: `mine`, Error: `really broken`},
	}}, nil)

	// another credential states the same UUID, registers something else entirely, and
	// reports an empty set, which would have been a complete replacement of a record
	// filed by UUID alone.  The body cannot redirect it either, the record is the
	// session's.
	cliB, _ := h.dial(t, credB, id, ``, nil)
	mustCall(t, cliB, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{ID: uuid.New(), Kinds: []dynamic.RunnerDefinition{kindDef(`wiz`)}}, nil)
	mustCall(t, cliB, dynamic.MethodReportStatus, dynamic.ReportStatusRequest{}, nil)

	if kinds := h.store.kindsOf(keyA); !slices.Equal(kinds, []string{`okta`}) {
		t.Errorf("another credential stating the UUID changed its registration to %v", kinds)
	}
	if kinds := h.store.kindsOf(keyB); !slices.Equal(kinds, []string{`wiz`}) {
		t.Errorf("the second credential's registration is %v, want [wiz]", kinds)
	}
	if rep := h.store.reported(keyA); !slices.Equal(rep, []uuid.UUID{mine}) {
		t.Errorf("another credential stating the UUID changed its report to %v", rep)
	}
	rows, err := h.store.RunnerStatuses(mine)
	if err != nil {
		t.Fatal(err)
	} else if len(rows) != 1 || rows[0].Credential != credAID || rows[0].OK() {
		t.Errorf("the runner's statuses are %+v, want the first credential's failure alone", rows)
	}
	ings, err := h.store.Ingesters()
	if err != nil {
		t.Fatal(err)
	} else if len(ings) != 2 {
		t.Errorf("one UUID on two credentials is %d records, want 2", len(ings))
	}

	// and the ingester on the first credential is still handed its runner, by poll and
	// by push, because the kinds it registered are still its own
	if names, err := runnerNames(cliA); err != nil {
		t.Fatal(err)
	} else if !slices.Equal(names, []string{`mine`}) {
		t.Errorf("the first credential's ingester is handed %v, want its runner", names)
	}
	rd, err := h.store.Runner(mine)
	if err != nil {
		t.Fatal(err)
	}
	if got := h.api.targeted(srvA, rd); got != pushApply {
		t.Errorf("a push of its runner would do %v to it, want pushApply", got)
	}
	if names, err := runnerNames(cliB); err != nil {
		t.Fatal(err)
	} else if len(names) != 0 {
		t.Errorf("the second credential is handed %v, it has nothing bound to it", names)
	}
	alive(t, `the session on the first credential`, cliA)
}

// TestForgetCredential covers what a deleted credential leaves behind.  Its sessions are
// closed and every record filed under it goes, while the same UUID's record under another
// credential, and everybody else, stays.
func TestForgetCredential(t *testing.T) {
	h := newHarness(t, true)
	credA, credAID := h.issue(t)
	credB, credBID := h.issue(t)
	id, other := uuid.New(), uuid.New()

	cliA, srvA := h.dial(t, credA, id, ``, nil)
	register(t, cliA, `okta`)
	otherA, otherSrv := h.dial(t, credA, other, ``, nil)
	register(t, otherA, `okta`)
	cliB, _ := h.dial(t, credB, id, ``, nil)
	register(t, cliB, `wiz`)

	// the order a caller follows: the credential is deleted first, so nothing can get
	// back in under it while its records are going
	h.creds.remove(credAID)
	closed, err := h.api.ForgetCredential(credAID)
	if err != nil {
		t.Fatalf("failed to forget a credential: %v", err)
	} else if closed != 2 {
		t.Errorf("forgetting a credential closed %d sessions, want 2", closed)
	}
	waitFor(t, `the deleted credential's sessions to close`, func() bool { return isClosed(srvA) && isClosed(otherSrv) })
	if got := h.store.forgotCredentials(); !slices.Equal(got, []uuid.UUID{credAID}) {
		t.Errorf("the store was told to forget credentials %v, want %v", got, credAID)
	}
	for _, key := range []IngesterKey{{UUID: id, Credential: credAID}, {UUID: other, Credential: credAID}} {
		if kinds := h.store.kindsOf(key); len(kinds) != 0 {
			t.Errorf("%v still registers %v under the deleted credential", key.UUID, kinds)
		}
	}
	if kinds := h.store.kindsOf(IngesterKey{UUID: id, Credential: credBID}); !slices.Equal(kinds, []string{`wiz`}) {
		t.Errorf("the same UUID under the other credential was left with %v, want [wiz]", kinds)
	}
	alive(t, `the session on the other credential`, cliB)

	if _, err := h.api.ForgetCredential(uuid.Nil()); err == nil {
		t.Error("forgetting the nil credential was accepted")
	}
	// a store that serves only the protocol cannot forget anything
	if _, err := NewAPI(protocolOnly{h.store}, nil).ForgetCredential(credBID); err == nil {
		t.Error("an API over a protocol-only store forgot a credential")
	}
}

// protocolOnly hides everything of a store but the protocol's four methods.
type protocolOnly struct{ ProtocolStore }

// TestHoldRefusesAClosedSession covers a write that reaches hold after its session was
// closed but before the session was untracked.  ForgetCredential closes sessions and then
// removes their records, and untracking happens only once a session has wound down, so
// without this a write in that gap would put back a record that had just been removed.
func TestHoldRefusesAClosedSession(t *testing.T) {
	h := newHarness(t, true)
	cred, _ := h.issue(t)
	cli, _ := h.dial(t, cred, uuid.New(), ``, nil)
	register(t, cli, `okta`)

	got := make(chan error, 1)
	h.probe = func(ctx context.Context) (any, error) {
		s, _ := rpc.SessionFrom(ctx)
		s.Close()
		// once OnSession has untracked it, nothing else will, so putting it back makes
		// the state exact: closed, and still tracked
		deadline := time.Now().Add(testWait)
		for h.holds(s) && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		h.api.mtx.Lock()
		h.api.ingesters[SessionKey(s)] = s
		h.api.mtx.Unlock()
		release, err := h.api.hold(ctx)
		if err == nil {
			release()
		}
		got <- err
		return nil, nil
	}
	call(cli, methodProbe, nil, nil) // the session closes under it, so it has no answer
	select {
	case err := <-got:
		if err == nil {
			t.Error("hold let a write through on a session that was closed")
		}
	case <-time.After(testWait):
		t.Fatal("the probe never ran")
	}
}
