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
	"slices"
	"sort"
	"sync"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// pushTimeout bounds a call down to an ingester.  A wedged ingester must not hold an HTTP
// handler open.
const pushTimeout = 10 * time.Second

// API is the server side of the dynamic config protocol.  It owns the store and the set
// of connected ingesters.
type API struct {
	store ProtocolStore
	// full is the same store when it implements everything, which is how ForgetIngester
	// reaches storage without NewAPI demanding sixteen methods from a caller that only
	// wants to serve ingesters.  Resolved once here rather than asserted on every call.
	full Store
	// pools answers what pools an ingester is in, see WithPoolMembership.  Nil means
	// nobody is in any pool.
	pools func(uuid.UUID) ([]string, error)
	// creds says which credentials are current, see WithCredentials.  Nil means every
	// credential the authority issued is accepted.
	creds CredentialStore
	// plugins holds delivered plugins, see WithPlugins.  Nil means this server has none.
	plugins PluginStore
	lgr     *log.Logger

	mtx       sync.RWMutex
	ingesters map[IngesterKey]*rpc.Session
}

// SessionKey is the ingester record a session reads and writes: the UUID it stated and the
// credential it proved.  Sessions are tracked under it too, so a newer session replaces an
// older one only within a credential, where every holder is trusted alike.  Tracked by UUID
// alone, a holder of one credential could state the UUID of an ingester on another and
// have that ingester's session closed as the older of the two.
func SessionKey(s *rpc.Session) IngesterKey {
	return IngesterKey{UUID: s.ID(), Credential: s.Credential()}
}

// Option adjusts an API at construction.  Anything that varies by deployment goes through
// one of these rather than growing NewAPI another parameter that most callers pass nil to.
type Option func(*API)

// WithPoolMembership teaches the API what pools an ingester belongs to, which is what
// lets a configuration be pinned to a pool.  fn is asked about the authenticated
// ingester's UUID and nothing else.
//
// Without it no ingester is in any pool, so a runner pinned to one reaches nobody rather
// than everybody.  That is the safe direction, and it is what the test server does: it has
// no membership data to answer from.
//
// Membership is never taken off the wire.  An ingester that could name its own pools in a
// poll body would be claiming every configuration pinned to any pool it cared to name,
// which is why listRunners discards what the body said and asks this instead.
func WithPoolMembership(fn func(uuid.UUID) ([]string, error)) Option {
	return func(a *API) { a.pools = fn }
}

// NewAPI builds the server half.  It takes only ProtocolStore: serving ingesters needs
// five methods, and a caller that is not also serving a management interface should not
// have to implement the rest to get there.
func NewAPI(store ProtocolStore, lgr *log.Logger, opts ...Option) *API {
	if lgr == nil {
		lgr = log.NewDiscardLogger()
	}
	full, _ := store.(Store)
	a := &API{
		store:     store,
		full:      full,
		lgr:       lgr,
		ingesters: map[IngesterKey]*rpc.Session{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// poolsOf is the pools the server says an ingester belongs to.
func (a *API) poolsOf(id uuid.UUID) (pools []string, err error) {
	if a.pools == nil || id == uuid.Nil() {
		return nil, nil
	}
	if pools, err = a.pools(id); err != nil {
		return nil, fmt.Errorf("failed to read the pools of %v %w", id, err)
	}
	return
}

// Mux builds the method set we expose to ingesters.
func (a *API) Mux() (m *rpc.Mux, err error) {
	m = rpc.NewMux()
	if err = m.Register(dynamic.MethodRegisterKinds, a.registerKinds); err != nil {
		return
	}
	if err = m.Register(dynamic.MethodListRunners, a.listRunners); err != nil {
		return
	}
	if err = m.Register(dynamic.MethodReportStatus, a.reportStatus); err != nil {
		return
	}
	// registered whether or not there is a plugin store: without one they answer that
	// there are no plugins, which reads better at the far end than an unknown method
	if err = m.Register(dynamic.MethodListPlugins, a.listPlugins); err != nil {
		return
	}
	err = m.Register(dynamic.MethodGetPlugin, a.getPlugin)
	return
}

// OnSession tracks a connected ingester for the life of its session, so the UI has
// somewhere to push a config change.
//
// Within a credential one UUID has one session, see SessionKey.  A new one replaces
// whatever was tracked for it and the old one is closed.  Usually the old one is already
// dead, a reconnect after a dropped connection, but nothing guarantees that: a cloned host
// carrying the same Ingester-UUID and credential, or any other holder of the credential,
// can state a UUID that is already connected.  Left open, the old session keeps polling
// untracked, so both receive a singleton pinned to that UUID, pushes skip one of them, and
// ForgetIngester believes it is not connected.
func (a *API) OnSession(s *rpc.Session) {
	id := s.ID()
	if _, ok := a.track(s); !ok {
		// a newer session for this UUID got here first, through its own calls or its
		// own OnSession: this one is the stale copy, and track already closed it
		return
	}
	a.lgr.Info("ingester connected",
		log.KV("id", id),
		log.KV("class", s.Class()),
		log.KV("remote", s.RemoteAddr()))

	<-s.Done()

	a.untrack(s)
	a.lgr.Info("ingester disconnected", log.KV("id", id), log.KVErr(s.Err()))
}

// track makes s the session tracked for its UUID unless a newer one already is.  Of two
// sessions for one UUID the newer wins, whichever of them reaches here first: OnSession
// runs alongside a session's first calls, so a reconnect's first call can arrive before
// its OnSession has replaced the previous session, and arrival order says nothing.
//
// The loser is closed.  first reports that s was not tracked before this call, and ok
// that s is the tracked session afterwards.
func (a *API) track(s *rpc.Session) (first, ok bool) {
	id, key := s.ID(), SessionKey(s)
	a.mtx.Lock()
	cur, tracked := a.ingesters[key]
	switch {
	case cur == s:
		ok = true
	case !tracked || s.NewerThan(cur):
		a.ingesters[key] = s
		first, ok = true, true
	}
	a.mtx.Unlock()

	switch {
	case !ok:
		a.lgr.Warn("closing a session a newer one for the same ingester replaced",
			log.KV("id", id),
			log.KV("remote", s.RemoteAddr()),
			log.KV("newer-remote", cur.RemoteAddr()))
		s.Close()
	case tracked && cur != s:
		a.lgr.Warn("ingester connected again while its previous session was open, closing the previous one",
			log.KV("id", id),
			log.KV("remote", s.RemoteAddr()),
			log.KV("previous-remote", cur.RemoteAddr()))
		cur.Close()
	}
	return
}

// untrack drops s from the tracked set unless a newer session has already replaced it.
func (a *API) untrack(s *rpc.Session) {
	a.mtx.Lock()
	if cur, ok := a.ingesters[SessionKey(s)]; ok && cur == s {
		delete(a.ingesters, SessionKey(s))
	}
	a.mtx.Unlock()
}

// ErrIngesterConnected is returned when an operation requires an ingester that is not
// currently talking to this server.
var ErrIngesterConnected = errors.New("ingester is connected")

// ForgetIngester drops an ingester this server is not currently talking to: its records
// under every credential, with their registrations and statuses (see
// Store.ForgetIngester).
//
// A connected one is refused.  Both delivery paths take an ingester's kinds from its
// registrations, so forgetting a live ingester would stop its polls and pushes alike
// until it happened to register again, with nothing anywhere reporting why.
//
// The guard lives here rather than in each caller so that a webserver and the test server
// cannot disagree about it.  A store knows nothing about sessions and cannot enforce this.
//
// For the case the feature exists for, a decommissioned box, the refusal costs nothing:
// such a box is not connected.
func (a *API) ForgetIngester(id uuid.UUID) error {
	if a.full == nil {
		return errors.New("this store serves the protocol only, it cannot forget an ingester")
	}
	// the lock is held across the check and the forget, so an ingester cannot connect
	// and register in between and have that registration deleted while it is live, and a
	// write already under way finishes first, see hold
	a.mtx.Lock()
	defer a.mtx.Unlock()
	// under any credential: forgetting covers this UUID's record under every one
	for key := range a.ingesters {
		if key.UUID == id {
			return fmt.Errorf("%w %v, stop or disconnect it first", ErrIngesterConnected, id)
		}
	}
	// the plugin reports go first.  They are the smaller half, and done in this order a
	// failure leaves the ingester still listed, so the forget can simply be asked for again.
	if a.plugins != nil {
		if err := a.plugins.ForgetPluginIngester(id); err != nil {
			return err
		}
	}
	if err := a.full.ForgetIngester(id); err != nil {
		return err
	}
	a.lgr.Info("forgot ingester", log.KV("ingester", id))
	return nil
}

// Connected lists the ingesters we can currently push to.
func (a *API) Connected() (r []*rpc.Session) {
	a.mtx.RLock()
	defer a.mtx.RUnlock()
	for _, s := range a.ingesters {
		r = append(r, s)
	}
	return
}

// registerKinds stores everything an ingester says it can run, filed under its session's
// record: the UUID it stated and the credential it proved, see IngesterKey.
//
// The identity comes from the session rather than from the body, so a body that claims a
// different UUID is ignored rather than believed.  The credential in the key is what stops
// a holder of another credential that states the same UUID from overwriting these.
func (a *API) registerKinds(ctx context.Context, params json.RawMessage) (any, error) {
	key, ok := sessionRecord(ctx)
	if !ok {
		return nil, fmt.Errorf("no session identity")
	}
	var req dynamic.RegisterKindsRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, fmt.Errorf("bad registration %w", err)
	}
	// the class comes from the session too, for the same reason the UUID does.  An
	// empty session class is an answer, not an invitation to read the body instead: an
	// ingester that authenticated with no class would otherwise be listed under any
	// class it cared to name while never being able to receive that class's runners.
	var class string
	if sess, ok := rpc.SessionFrom(ctx); ok {
		class = sess.Class()
	}
	release, err := a.hold(ctx)
	if err != nil {
		return nil, err
	}
	// deferred, a store that panics must not leave the lock held: the panic is recovered
	// by the session, and every later claim and forget would wait on it forever
	defer release()
	// a kind that says it is run from a delivered plugin is held to the plugin this
	// server stores, and described by that plugin's manifest rather than by the body
	kinds, dropped, err := a.vetPluginKinds(key.Credential, req.Kinds)
	if err != nil {
		return nil, err
	}
	if err = a.store.ReplaceKinds(key, class, kinds); err != nil {
		return nil, err
	}
	if a.plugins != nil {
		if err = a.plugins.ReplacePluginReport(key, req.Plugins); err != nil {
			return nil, err
		}
	}
	if len(dropped) > 0 {
		a.lgr.Warn("dropped plugin kinds from a registration",
			log.KV("ingester", key.UUID), log.KV("credential", key.Credential), log.KV("kinds", dropped))
	}
	a.lgr.Info("registered kinds",
		log.KV("ingester", key.UUID),
		log.KV("credential", key.Credential),
		log.KV("class", class),
		log.KV("count", len(kinds)))
	return map[string]any{`ok`: true, `dropped`: dropped}, nil
}

// listRunners hands an ingester the configurations it should be running: the ones whose
// kind it can actually run and whose assignment names it, its class, or nobody.
func (a *API) listRunners(ctx context.Context, params json.RawMessage) (any, error) {
	var q dynamic.RunnerQuery
	if len(params) > 0 {
		if err := json.Unmarshal(params, &q); err != nil {
			return nil, fmt.Errorf("bad query %w", err)
		}
	}
	// the identity is the session's, not whatever the body asked for.  A configuration
	// pinned to specific UUIDs or classes would be trivially reachable otherwise, an
	// ingester would just claim to be someone it is not.  No session identity, or the
	// nil one, gets nothing: every other handler refuses it, and this one hands out the
	// configurations.
	key, ok := sessionRecord(ctx)
	if !ok {
		return nil, fmt.Errorf("no session identity")
	} else if err := a.claim(ctx); err != nil {
		return nil, err
	}
	sess, _ := rpc.SessionFrom(ctx)
	q.ID = key.UUID
	q.Class = sess.Class()
	// the credential is the session's too, and unlike the UUID and class it is proven.
	// It decides which runners exist for this ingester at all, see RunnerQuery.Matches.
	q.CredentialID = key.Credential
	// the kinds are the ones this ingester registered, see RunnerQuery: the body can
	// only narrow them.  Taking the body's word would hand configurations to an ingester
	// that never registered, or that was forgotten, which is the rule the catalog and
	// the push path already follow.
	kinds, err := a.store.IngesterKinds(key)
	if err != nil {
		return nil, err
	}
	registered := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		registered[k.Kind] = true
	}
	q.Kinds = slices.DeleteFunc(q.Kinds, func(k string) bool { return !registered[k] })
	// SingletonKinds is kept from the body, it can only ever narrow what this ingester
	// is handed, and the kinds its registrations declare singletons are added to it
	q.SingletonKinds = append(q.SingletonKinds, singletonKinds(kinds)...)
	// pools are the same story and are overwritten rather than defaulted, so a body that
	// named some does not keep them, see WithPoolMembership
	pools, err := a.poolsOf(q.ID)
	if err != nil {
		return nil, err
	}
	q.Pools = pools
	all, err := a.store.Runners()
	if err != nil {
		return nil, err
	}
	// only the runners bound to this session's credential can be its, see
	// RunnerQuery.Matches, so only those are worth asking the catalog about
	mine := make([]dynamic.RunnerDefinition, 0, len(all))
	for _, rd := range all {
		if rd.CredentialID == key.Credential {
			mine = append(mine, rd)
		}
	}
	// Whether each is a singleton is what this credential's registrations say now, not
	// whatever the store handed back with it, see Singleton.  A catalog that cannot be
	// read fails the poll: guessing "not a singleton" would hand one configuration to
	// every ingester that can run it.
	if err = MarkSingletons(a.store, mine); err != nil {
		return nil, err
	}
	var set dynamic.RunnerSet
	for _, rd := range mine {
		if q.Matches(rd) {
			set.Runners = append(set.Runners, rd)
		}
	}
	a.lgr.Info("listed runners",
		log.KV("ingester", q.ID),
		log.KV("class", q.Class),
		log.KV("kinds", len(q.Kinds)),
		log.KV("matched", len(set.Runners)))
	return set, nil
}

// reportStatus records what an ingester makes of the configurations it was handed.
//
// The identity comes from the session rather than the body, for the same reason
// registerKinds takes it from there: otherwise any authenticated ingester could plant a
// failure against another one's name, or clear a real one.
//
// The report is the complete set for that ingester record, so it replaces rather than
// merges, which is what lets a runner that has come good clear itself.  It replaces only
// the session's own record: the same UUID's rows under another credential are not its to
// clear.
func (a *API) reportStatus(ctx context.Context, params json.RawMessage) (any, error) {
	key, ok := sessionRecord(ctx)
	if !ok {
		return nil, fmt.Errorf("no session identity")
	}
	var req dynamic.ReportStatusRequest
	if len(params) > 0 {
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, fmt.Errorf("bad status report %w", err)
		}
	}
	release, err := a.hold(ctx)
	if err != nil {
		return nil, err
	}
	defer release() // deferred for the same reason as in registerKinds
	statuses, dropped, err := a.ownStatuses(ctx, req.Statuses)
	if err != nil {
		return nil, err
	}
	req.Statuses = statuses
	if err = a.store.ReplaceStatuses(key, req.Statuses); err != nil {
		return nil, err
	}
	if dropped > 0 {
		a.lgr.Warn("dropped statuses for runners bound to another credential",
			log.KV("ingester", key.UUID), log.KV("credential", key.Credential), log.KV("dropped", dropped))
	}
	var bad int
	for _, rs := range req.Statuses {
		if !rs.OK() {
			bad++
		}
	}
	a.lgr.Info("recorded runner status",
		log.KV("ingester", key.UUID),
		log.KV("credential", key.Credential),
		log.KV("reported", len(req.Statuses)),
		log.KV("failing", bad))
	return map[string]any{`ok`: true}, nil
}

// ownStatuses keeps the statuses a session may report: those for runners bound to the
// credential it connected with, and those for runners this server holds no definition
// for, which is how an orphan is noticed.  A status for a runner bound to a different
// credential is dropped, and so is one for a runner bound to none, which no ingester is
// handed.  The UUID a session reports under is only a statement, and without this any
// holder of one credential could plant a failure, or a false all clear, against a runner
// that belongs to another.
func (a *API) ownStatuses(ctx context.Context, in []dynamic.RunnerStatus) (out []dynamic.RunnerStatus, dropped int, err error) {
	sess, ok := rpc.SessionFrom(ctx)
	if !ok || len(in) == 0 {
		return in, 0, nil
	}
	all, err := a.store.Runners()
	if err != nil {
		return nil, 0, err
	}
	bound := make(map[uuid.UUID]uuid.UUID, len(all))
	for _, rd := range all {
		bound[rd.UUID] = rd.CredentialID
	}
	out = make([]dynamic.RunnerStatus, 0, len(in))
	for _, rs := range in {
		if cred, known := bound[rs.UUID]; known && cred != sess.Credential() {
			dropped++
			continue
		}
		out = append(out, rs)
	}
	return
}

// Push sends a configuration down to the connected ingesters it is actually meant for,
// and reports which ones took it.
//
// The assignment is applied here, not just at poll time.  A push is how a change reaches
// an ingester promptly, so if it ignored the assignment a configuration pinned to one
// ingester would still land on every other one the moment it was saved, and the pinning
// would only work until the next save.  The rule is the same RunnerQuery.Matches the poll
// uses, so the two paths cannot disagree.
//
// With no ingester connected, or none that the configuration is meant for, it is simply
// stored and picked up on the next poll.  That is a normal state, not a failure.
func (a *API) Push(rd dynamic.RunnerDefinition) (delivered int, errs []string) {
	sessions := a.Connected()
	if len(sessions) == 0 {
		return
	}
	// Whether this is a singleton is the catalog's word and not the caller's, the same as
	// on the poll, see Singleton.  If the catalog cannot be read nobody is sent the
	// configuration: the ingesters that can run its kind are asked to poll instead, and
	// the poll decides once the store answers.
	single, serr := Singleton(a.store, rd)
	if serr != nil {
		a.lgr.Error("failed to tell whether a configuration is a singleton, it was not pushed",
			log.KV("kind", rd.Kind), log.KV("name", rd.Name), log.KVErr(serr))
	}
	rd.Singleton = single
	targets := make([]*rpc.Session, 0, len(sessions))
	var others []*rpc.Session
	for _, s := range sessions {
		switch act := a.targeted(s, rd); {
		case act == pushApply && serr == nil:
			targets = append(targets, s)
		case act != pushSkip:
			others = append(others, s)
		}
	}
	// A push can only add or change, so an ingester that can run the kind but is no
	// longer meant to have this configuration, the old owner of a re-pinned singleton
	// for instance, would keep running it until its next poll.  Asking those to poll now
	// is what takes it off them promptly.  Nothing waits on it and nothing is reported:
	// it is a hint, the poll is still what decides.
	for _, s := range others {
		go func(s *rpc.Session) {
			ctx, cf := context.WithTimeout(context.Background(), pushTimeout)
			defer cf()
			if err := s.Call(ctx, dynamic.MethodRefresh, nil, nil); err != nil {
				a.lgr.Debug("ingester did not take a refresh", log.KV("id", s.ID()), log.KVErr(err))
			}
		}(s)
	}
	if len(targets) == 0 {
		return
	}

	// Each ingester gets its own deadline and its own goroutine.  Sharing one timeout
	// across the loop meant the budget was spent rather than applied: with enough
	// ingesters the ones at the back were reported as having refused a configuration they
	// were never actually asked about, and one slow ingester was enough to do it.  Running
	// them together also keeps the handler that is waiting on this from being held open
	// for the sum of every ingester's timeout.
	type outcome struct {
		id  uuid.UUID
		err error
	}
	results := make(chan outcome, len(targets))
	var wg sync.WaitGroup
	for _, s := range targets {
		wg.Add(1)
		go func(s *rpc.Session) {
			defer wg.Done()
			ctx, cf := context.WithTimeout(context.Background(), pushTimeout)
			defer cf()
			results <- outcome{id: s.ID(), err: s.Call(ctx, dynamic.MethodApplyConfig, rd, nil)}
		}(s)
	}
	wg.Wait()
	close(results)

	for res := range results {
		if res.err != nil {
			a.lgr.Error("failed to push config",
				log.KV("id", res.id),
				log.KV("kind", rd.Kind),
				log.KV("name", rd.Name), log.KVErr(res.err))
			errs = append(errs, fmt.Sprintf("%v: %v", res.id, res.err))
			continue
		}
		delivered++
	}
	// the map iteration behind Connected has no order, so give the operator a stable one
	sort.Strings(errs)
	return
}

// pushAction is what Push does about one connected ingester.
type pushAction int

const (
	pushSkip    pushAction = iota // cannot run the kind, or we cannot tell
	pushApply                     // meant for it, send the configuration
	pushRefresh                   // can run the kind but is not meant to have this one
)

// targeted decides what a configuration means to one connected ingester, using the kinds
// that ingester registered and the identity its session authenticated with.  The caller
// has already set rd.Singleton from the catalog, see Push.
func (a *API) targeted(s *rpc.Session, rd dynamic.RunnerDefinition) pushAction {
	// nothing is pushed to a session whose credential has been withdrawn, it is closed
	if a.sessionCurrent(s) != nil {
		return pushSkip
	}
	kinds, err := a.store.IngesterKinds(SessionKey(s))
	if err != nil {
		a.lgr.Error("failed to read an ingester's kinds", log.KV("id", s.ID()), log.KVErr(err))
		return pushSkip // we cannot show it is meant for them, so do not send it
	}
	pools, err := a.poolsOf(s.ID())
	if err != nil {
		a.lgr.Error("failed to read an ingester's pools", log.KV("id", s.ID()), log.KVErr(err))
		// we cannot show it is meant for them, so do not send it, but a refresh is
		// harmless and lets the poll decide
		pools = nil
	}
	q := dynamic.RunnerQuery{ID: s.ID(), Class: s.Class(), CredentialID: s.Credential(), Pools: pools, SingletonKinds: singletonKinds(kinds)}
	for _, k := range kinds {
		q.Kinds = append(q.Kinds, k.Kind)
	}
	if err == nil && q.Matches(rd) {
		return pushApply
	} else if slices.Contains(q.Kinds, rd.Kind) {
		return pushRefresh
	}
	return pushSkip
}

// claim makes sure the calling session is the one tracked for its UUID before a handler
// touches the store on its behalf.
//
// A session replaced by a newer one for the same UUID is refused, see track.  One not
// tracked yet is tracked here: OnSession runs alongside a session's first calls rather
// than before them, and an untracked session registering kinds is what ForgetIngester
// would otherwise race, finding nobody connected and deleting the registration that
// session had just written.  Tracking under the lock ForgetIngester holds closes that for
// a session that has not been tracked yet; hold closes it for a write still running when
// the session ends.
func (a *API) claim(ctx context.Context) error {
	s, ok := rpc.SessionFrom(ctx)
	if !ok {
		return nil
	}
	// a credential revoked, regenerated or deleted since this session authenticated ends
	// it here, at its next call, whichever webserver the change was made through
	if err := a.sessionCurrent(s); err != nil {
		return err
	}
	first, ok := a.track(s)
	if !ok {
		return errSuperseded
	} else if first {
		// OnSession drops it when it ends, but an API used without OnSession would
		// otherwise list it as connected forever
		go func() {
			<-s.Done()
			a.untrack(s)
		}()
	}
	return nil
}

// hold is claim for a handler about to write to the store on the session's behalf.  It
// returns holding the read side of the lock that ForgetIngester and track take for
// writing, and the caller defers release and writes.
//
// claim alone only says the session was current when it was checked.  A write that is
// still running when the session drops, or when a newer session for the same UUID
// replaces it, would otherwise land afterwards: a forgotten ingester would come back
// registered, and a superseded session would overwrite its replacement.  Held across the
// write, neither can happen in between, and once either has happened the check here
// refuses.  Nothing called while holding it may take a.mtx again.
func (a *API) hold(ctx context.Context) (release func(), err error) {
	if err = a.claim(ctx); err != nil {
		return nil, err
	}
	s, ok := rpc.SessionFrom(ctx)
	if !ok {
		return func() {}, nil
	}
	a.mtx.RLock()
	if a.ingesters[SessionKey(s)] != s {
		// dropped or replaced between the claim and here
		a.mtx.RUnlock()
		return nil, errSuperseded
	}
	select {
	case <-s.Done():
		// closed, by ForgetCredential for one, but not untracked yet: untracking happens
		// once the session has wound down, and a write let through in that gap would land
		// after the records it belongs to were forgotten
		a.mtx.RUnlock()
		return nil, errSuperseded
	default:
	}
	return a.mtx.RUnlock, nil
}

// errSuperseded refuses a call from a session a newer one for the same UUID replaced.
var errSuperseded = errors.New("this session was replaced by a newer one for the same ingester")

// singletonKinds names the kinds an ingester's own registrations declare singletons,
// which RunnerQuery.Matches adds to whatever the query already said.
//
// This is on top of what the catalog says of each runner, see Singleton, and it only ever
// narrows.  The catalog answers with the newest registration under the credential, so an
// ingester whose own build calls a kind a singleton while a newer registration under the
// same credential does not is still never handed a configuration of it that is not pinned
// to it alone.
func singletonKinds(kinds []dynamic.RunnerDefinition) (r []string) {
	for _, k := range kinds {
		if k.Singleton {
			r = append(r, k.Kind)
		}
	}
	return
}

// sessionRecord pulls the calling ingester's record out of the handler context.  The
// identity comes from the authenticated session rather than from the request body, so an
// ingester cannot register kinds or claim configurations on behalf of another.  A session
// with no UUID or no credential has no record.
func sessionRecord(ctx context.Context) (key IngesterKey, ok bool) {
	var s *rpc.Session
	if s, ok = rpc.SessionFrom(ctx); !ok {
		return
	}
	key = SessionKey(s)
	ok = key.Check() == nil
	return
}
