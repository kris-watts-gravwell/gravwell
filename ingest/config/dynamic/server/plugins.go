/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// This file is the server's half of delivered plugins: what is stored, who is offered
// what, and what is believed of an ingester that says it is running one.
//
// The server is a distributor.  It never evaluates a plugin and it is not what decides
// whether one may run: an ingester checks every plugin it is sent against its own
// configuration, see the hosted plugin packages.  What the server does decide is which
// version of a plugin is the current one and which credentials it is offered to, and it
// holds a kind that is run from a plugin to the description in the manifest it stores
// rather than to whatever an ingester said about it.
//
// Nothing here reads a manifest.  Whoever accepts an upload checks the package and hands
// the store a PluginVersion with the description already taken out of it, which keeps
// this package free of any one plugin format.

var (
	// ErrPluginConflict refuses a write that contradicts what is stored: another package
	// under the same identity and version, a kind another plugin holds, a version of a
	// plugin that would move it to another kind, or a second, different signature.
	ErrPluginConflict = errors.New("plugin conflicts with one that is stored")
	// ErrPluginInUse refuses removing something that is still relied on.
	ErrPluginInUse = errors.New("plugin is in use")
	// ErrNoPlugins is the answer of a server that holds no plugins to a request for one.
	// Asked which plugins it offers, such a server answers with an empty list.
	ErrNoPlugins = errors.New("this server does not hold plugins")
)

// PluginVersion is one stored version of a plugin, as a store keeps it beside the
// package's bytes.
type PluginVersion struct {
	dynamic.PluginInfo

	// Prototype is the kind as the manifest describes it.  It is what the catalog shows
	// and what runners are checked against wherever this version describes the kind, in
	// place of anything an ingester registers.
	Prototype dynamic.RunnerDefinition

	// KeyID is the key the version's signature names, and empty when it has none.  The
	// server cannot say whether that key is trusted, only an ingester's own configuration
	// can, so this is for showing an operator and for nothing else.
	KeyID string

	Uploaded time.Time // the store's clock, set when the version is first stored
}

// Signed reports whether the version carries a signature.
func (pv PluginVersion) Signed() bool { return pv.KeyID != `` }

// Check refuses a version a store must not hold.
func (pv PluginVersion) Check() error {
	switch {
	case !dynamic.ValidPluginDigest(pv.Digest):
		return errors.New("plugin version has no digest")
	case pv.ID == ``:
		return errors.New("plugin version has no ID")
	case pv.Engine == `` || pv.API <= 0:
		return errors.New("plugin version names no engine and API")
	case pv.Prototype.Kind != pv.Kind:
		return fmt.Errorf("plugin version is for kind %q and describes %q", pv.Kind, pv.Prototype.Kind)
	}
	if err := dynamic.CheckKindName(pv.Kind); err != nil {
		return err
	}
	// the prototype is held to what any registration is held to
	if _, err := NormalizeKind(pv.Prototype); err != nil {
		return err
	}
	return nil
}

// Plugin is one kind's delivered plugin: which of its stored versions is the current one,
// and which credentials' ingesters are offered it.
type Plugin struct {
	Kind string
	ID   string

	// Enabled is the digest of the version ingesters are offered, and empty while the
	// plugin is disabled.  One version at a time: enabling another is how a fleet is
	// upgraded or rolled back, and it is one write.
	Enabled string

	// OfferAll offers the plugin to every credential.  When it is false only the
	// credentials listed are offered it, and an empty list offers it to nobody: a list
	// that has lost its last credential never turns into "everyone".
	OfferAll    bool
	Credentials []uuid.UUID
}

// OfferedTo reports whether a credential's ingesters are offered this plugin.  It says
// nothing about whether a version is enabled.
func (p Plugin) OfferedTo(credential uuid.UUID) bool {
	if credential == uuid.Nil() {
		return false
	}
	return p.OfferAll || slices.Contains(p.Credentials, credential)
}

// PluginReportRow is what one ingester record last said about delivered plugins.
type PluginReportRow struct {
	Ingester   uuid.UUID
	Credential uuid.UUID
	Report     dynamic.PluginReport
	Updated    time.Time
}

// Key is the ingester record the report was made under.
func (r PluginReportRow) Key() IngesterKey {
	return IngesterKey{UUID: r.Ingester, Credential: r.Credential}
}

// PluginStore is what a server needs persisted to hold delivered plugins and hand them
// out.  It is separate from Store and optional: a server given none offers ingesters no
// plugins, and everything else carries on.
//
// TestPluginStore in this package is the contract.  The rules about what may be stored are
// CheckPluginVersion's, so that two backends cannot disagree about them.
type PluginStore interface {
	// PutPluginVersion stores one version of a plugin and its package, and makes the
	// plugin's own record if this is its first version: disabled, and offered to every
	// credential once it is enabled.
	//
	// The version is checked with PluginVersion.Check and against what is stored with
	// CheckPluginVersion.  A digest that is already stored is not an error and changes
	// nothing, with one exception: the signature is not part of the digest, so a package
	// that brings one to a version stored without is how that version becomes signed.
	// stored is the version as held afterwards and created says whether it is new.
	PutPluginVersion(pv PluginVersion, pkg dynamic.PluginPackage) (stored PluginVersion, created bool, err error)

	// PluginVersion is one stored version by digest, or ErrNotFound.
	PluginVersion(digest string) (PluginVersion, error)

	// PluginPackage is a stored version's bytes, exactly as they were stored, or
	// ErrNotFound.
	PluginPackage(digest string) (dynamic.PluginPackage, error)

	// PluginVersions is every stored version.
	PluginVersions() ([]PluginVersion, error)

	// DeletePluginVersion removes one version.  Two are refused with ErrPluginInUse.  The
	// enabled version: switch or disable first.  And a plugin's last version, enabled or
	// not: a plugin with no version left is a deleted plugin, and deleting a plugin has
	// a rule of its own about the runners that depend on it, see RemovePlugin.  Taking
	// the last version away here would be a way round that rule, so the only way to
	// remove a plugin is to delete the plugin.  ErrNotFound when the digest is not
	// stored.  It does not look at which ingesters run the version, see
	// RemovePluginVersion.
	DeletePluginVersion(digest string) error

	// Plugins is every plugin's record, and Plugin is one by kind or ErrNotFound.
	Plugins() ([]Plugin, error)
	Plugin(kind string) (Plugin, error)

	// UpdatePlugin sets which version of a plugin is enabled and whom it is offered to.
	// Enabled has to be empty or the digest of a stored version of that kind.  Kind names
	// the plugin and ID is not changed.  ErrNotFound when there is no such plugin.
	UpdatePlugin(p Plugin) error

	// DeletePlugin removes a plugin's record and every version of it.  It does not look
	// at runners, see RemovePlugin.  ErrNotFound when there is no such plugin.
	DeletePlugin(kind string) error

	// ReplacePluginReport records what one ingester record said about delivered plugins,
	// replacing what was held for it.  A nil report removes it: the ingester no longer
	// takes delivered plugins.
	ReplacePluginReport(key IngesterKey, report *dynamic.PluginReport) error

	// PluginReports is every ingester record's report.
	PluginReports() ([]PluginReportRow, error)

	// ForgetPluginIngester removes the reports made under one ingester UUID, whatever
	// credential each was made on.  It is the plugin half of Store.ForgetIngester.
	ForgetPluginIngester(id uuid.UUID) error

	// ForgetPluginCredential removes the reports made under one credential and takes that
	// credential out of every plugin's offer list.  It is the plugin half of
	// Store.ForgetCredential.  A plugin left offered to no credential stays that way.
	ForgetPluginCredential(credential uuid.UUID) error
}

// CheckPluginVersion says what storing a version would mean against what is already held.
//
// have is every stored version.  It answers with the stored version of the same digest
// when there is one, so that a caller can treat a repeat upload as a repeat, and with
// addSignature when that version has no signature and the incoming one does.  Everything
// it refuses is ErrPluginConflict:
//
//   - the same ID and version under another digest: a version is published once;
//   - a version of an ID that is stored under another kind: enabling it would move the
//     plugin's runners to a kind they were not written for;
//   - a kind that a different ID already holds;
//   - a signature for a version that already has a different one.
//
// A kind that ingesters also have compiled in is not a conflict.  Which of the two an
// ingester runs is decided by version, on the ingester, and which describes the kind is
// DescribeKind's to say.
func CheckPluginVersion(have []PluginVersion, pv PluginVersion) (same *PluginVersion, addSignature bool, err error) {
	if err = pv.Check(); err != nil {
		return nil, false, err
	}
	for i := range have {
		cur := have[i]
		switch {
		case cur.Digest == pv.Digest:
			same = &have[i]
			if pv.KeyID != `` && cur.KeyID != `` && pv.KeyID != cur.KeyID {
				return nil, false, fmt.Errorf("%w: version %s of %s is already signed, by key %s", ErrPluginConflict, cur.Version, cur.ID, cur.KeyID)
			}
			addSignature = pv.KeyID != `` && cur.KeyID == ``
		case cur.ID == pv.ID && cur.Kind != pv.Kind:
			return nil, false, fmt.Errorf("%w: %s is stored as kind %s, a version of it cannot be kind %s", ErrPluginConflict, pv.ID, cur.Kind, pv.Kind)
		case cur.ID != pv.ID && cur.Kind == pv.Kind:
			return nil, false, fmt.Errorf("%w: kind %s belongs to plugin %s", ErrPluginConflict, pv.Kind, cur.ID)
		case cur.ID == pv.ID && cur.CanonicalVersion() == pv.CanonicalVersion():
			return nil, false, fmt.Errorf("%w: version %s of %s is already stored with other contents", ErrPluginConflict, pv.Version, pv.ID)
		}
	}
	return same, addSignature, nil
}

// SamePackage reports whether two packages are the same bytes.
func SamePackage(a, b dynamic.PluginPackage) bool {
	return bytes.Equal(a.Manifest, b.Manifest) && bytes.Equal(a.Source, b.Source) &&
		bytes.Equal(a.License, b.License) && bytes.Equal(a.Icon, b.Icon) && bytes.Equal(a.Signature, b.Signature)
}

// DescribeKind picks the one definition that describes a kind on a credential, out of
// everything that could: what each ingester record under the credential registered for
// the kind, and the plugin version that is enabled for the kind and offered to the
// credential, if there is one.  ok is false when nothing describes it.
//
// The highest version wins.  It is the same rule an ingester applies to itself when it has
// a kind compiled in and is offered a plugin of the same name, so the catalog and the
// fleet reach the same answer:
//
//   - A registration made from compiled-in code competes at the version its metadata
//     declares, and one that declares none at 0.0.0.
//   - The enabled plugin competes at its own version, and only once some ingester under
//     the credential has registered the kind from that plugin: a plugin nobody there has
//     loaded cannot be configured, exactly as a compiled-in kind nobody has registered
//     cannot.  It is described by the manifest the server holds, not by the registration.
//   - Between a plugin and compiled-in code at the same version, compiled-in wins.
//   - Between two compiled-in registrations at the same version, the newer wins.
//
// A registration made from a plugin never describes the kind itself.  With the plugin
// enabled it is the plugin's manifest that does; with it disabled, withdrawn from the
// credential or deleted, the registration is a leftover that the ingester drops at its
// next poll.
//
// registered is oldest first.  The answer does not depend on which ingester connected
// last, only on what is stored.
func DescribeKind(registered []dynamic.RunnerDefinition, enabled *PluginVersion) (rd dynamic.RunnerDefinition, ok bool) {
	var compiled *dynamic.RunnerDefinition
	var loaded bool
	for i := range registered {
		cur := &registered[i]
		if src := pluginSource(*cur); src != nil {
			loaded = loaded || enabled == nil || src.ID == `` || src.ID == enabled.ID
			continue
		}
		// the later of two equals takes it, so not lower rather than higher
		if compiled == nil || !lower(kindVersion(*cur), kindVersion(*compiled)) {
			compiled = cur
		}
	}
	if enabled != nil && loaded {
		// strictly higher: a tie goes to compiled-in
		if compiled == nil || lower(kindVersion(*compiled), enabled.CanonicalVersion()) {
			return PluginPrototype(*enabled), true
		}
	}
	if compiled != nil {
		return *compiled, true
	}
	return rd, false
}

// PluginPrototype is the definition a stored plugin version gives its kind: the manifest's
// description, marked with the version it came from.
func PluginPrototype(pv PluginVersion) dynamic.RunnerDefinition {
	rd := pv.Prototype
	md := dynamic.RunnerMetadata{}
	if rd.Metadata != nil {
		md = *rd.Metadata
	}
	md.Version = pv.CanonicalVersion()
	md.Plugin = &dynamic.PluginSource{ID: pv.ID, Digest: pv.Digest}
	rd.Metadata = &md
	// every delivered plugin is a singleton, whatever was stored with it
	rd.Singleton = true
	// and a description, like any registration: no identity, and no values.  A manifest
	// gives its variables defaults, which the plugin's host applies when a runner leaves
	// one unset; they are not offered to an operator as what a field starts as.
	rd.Name, rd.UUID, rd.Assigned, rd.CredentialID = ``, uuid.Nil(), nil, uuid.Nil()
	if len(rd.Variables) > 0 {
		vars := make([]dynamic.Variable, len(rd.Variables))
		for i, v := range rd.Variables {
			v.Value, v.Metadata = nil, nil
			vars[i] = v
		}
		rd.Variables = vars
	}
	return rd
}

// pluginSource is the plugin a registration says its kind is run from, or nil for
// compiled-in code.
func pluginSource(rd dynamic.RunnerDefinition) *dynamic.PluginSource {
	if rd.Metadata == nil {
		return nil
	}
	return rd.Metadata.Plugin
}

// kindVersion is the version a registration competes at, see DescribeKind.
func kindVersion(rd dynamic.RunnerDefinition) (v types.CanonicalVersion) {
	if rd.Metadata != nil {
		v = rd.Metadata.Version
	}
	return
}

// lower reports whether version a is strictly lower than version b.
func lower(a, b types.CanonicalVersion) bool { return a.Compare(b) > 0 }

// PluginBeatsCompiled is the version rule in one place, for the end that has a kind
// compiled in and is offered a plugin of the same name: the plugin is run only when its
// version is strictly higher.  A compiled-in plugin that declares no version counts as
// 0.0.0.
func PluginBeatsCompiled(plugin, compiled types.CanonicalVersion) bool {
	return lower(compiled, plugin)
}

// Refresh asks connected ingesters to poll now, the ones pick chooses or all of them when
// it is nil, and reports how many were asked.  It is how a change that is not a runner,
// a plugin enabled or withdrawn, reaches an ingester promptly.  It is a hint and nothing
// waits on it: an ingester that misses one finds out at its next poll.
func (a *API) Refresh(pick func(IngesterKey) bool) (asked int) {
	for _, s := range a.Connected() {
		if pick != nil && !pick(SessionKey(s)) {
			continue
		}
		asked++
		go func(s *rpc.Session) {
			ctx, cf := context.WithTimeout(context.Background(), pushTimeout)
			defer cf()
			if err := s.Call(ctx, dynamic.MethodRefresh, nil, nil); err != nil {
				a.lgr.Debug("ingester did not take a refresh", log.KV("id", s.ID()), log.KVErr(err))
			}
		}(s)
	}
	return
}

// EnabledFor is the plugin version that is enabled for a kind and offered to a
// credential, or nil.  It is what DescribeKind is handed.
func EnabledFor(ps PluginStore, kind string, credential uuid.UUID) (*PluginVersion, error) {
	if ps == nil {
		return nil, nil
	}
	p, err := ps.Plugin(kind)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if p.Enabled == `` || !p.OfferedTo(credential) {
		return nil, nil
	}
	pv, err := ps.PluginVersion(p.Enabled)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return &pv, nil
}

// WithPlugins gives the API a plugin store, which is what lets it answer the two methods
// ingesters fetch plugins with and hold a plugin kind's registration to the stored
// manifest.  Without one ingesters are offered no plugins.
func WithPlugins(ps PluginStore) Option {
	return func(a *API) { a.plugins = ps }
}

// listPlugins answers an ingester with the plugins it should hold: for each plugin that is
// enabled and offered to the credential it connected with, the enabled version, if it was
// written for an engine and API the ingester says it has.
func (a *API) listPlugins(ctx context.Context, params json.RawMessage) (any, error) {
	key, ok := sessionRecord(ctx)
	if !ok {
		return nil, fmt.Errorf("no session identity")
	} else if err := a.claim(ctx); err != nil {
		return nil, err
	}
	if a.plugins == nil {
		// none are offered, and that is an answer rather than a refusal.  This server
		// drops every kind that claims to be run from a plugin, see vetPluginKinds, so an
		// ingester that went on running one it kept from before would lose the kind
		// altogether, along with any compiled-in kind the plugin stands in for.
		return dynamic.PluginList{}, nil
	}
	var req dynamic.ListPluginsRequest
	if len(params) > 0 {
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, fmt.Errorf("bad plugin query %w", err)
		}
	}
	all, err := a.plugins.Plugins()
	if err != nil {
		return nil, err
	}
	var list dynamic.PluginList
	for _, p := range all {
		if p.Enabled == `` || !p.OfferedTo(key.Credential) {
			continue
		}
		pv, err := a.plugins.PluginVersion(p.Enabled)
		if errors.Is(err, ErrNotFound) {
			continue // deleted between the two reads
		} else if err != nil {
			return nil, err
		}
		if pv.Engine != req.Engine || !slices.Contains(req.APIs, pv.API) {
			continue // the ingester could only refuse it
		}
		list.Plugins = append(list.Plugins, pv.PluginInfo)
	}
	slices.SortFunc(list.Plugins, func(x, y dynamic.PluginInfo) int { return bytes.Compare([]byte(x.Kind), []byte(y.Kind)) })
	return list, nil
}

// getPlugin hands an ingester one plugin version.  Only the version that is enabled for
// its plugin, and only when that plugin is offered to the ingester's credential: a digest
// is not a secret, and knowing one must not be enough to be sent a plugin meant for
// another credential.  Anything else is not found, whether or not it is stored.
func (a *API) getPlugin(ctx context.Context, params json.RawMessage) (any, error) {
	key, ok := sessionRecord(ctx)
	if !ok {
		return nil, fmt.Errorf("no session identity")
	} else if err := a.claim(ctx); err != nil {
		return nil, err
	}
	if a.plugins == nil {
		return nil, ErrNoPlugins
	}
	var req dynamic.GetPluginRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, fmt.Errorf("bad plugin request %w", err)
	}
	missing := fmt.Errorf("plugin %s %w", req.Digest, ErrNotFound)
	if !dynamic.ValidPluginDigest(req.Digest) {
		return nil, missing
	}
	pv, err := a.plugins.PluginVersion(req.Digest)
	if errors.Is(err, ErrNotFound) {
		return nil, missing
	} else if err != nil {
		return nil, err
	}
	p, err := a.plugins.Plugin(pv.Kind)
	if errors.Is(err, ErrNotFound) || (err == nil && (p.Enabled != pv.Digest || !p.OfferedTo(key.Credential))) {
		return nil, missing
	} else if err != nil {
		return nil, err
	}
	pkg, err := a.plugins.PluginPackage(pv.Digest)
	if errors.Is(err, ErrNotFound) {
		return nil, missing
	} else if err != nil {
		return nil, err
	}
	a.lgr.Info("sent a plugin",
		log.KV("ingester", key.UUID), log.KV("credential", key.Credential),
		log.KV("kind", pv.Kind), log.KV("version", pv.Version), log.KV("digest", pv.Digest))
	return pkg, nil
}

// vetPluginKinds holds the kinds a registration says are run from plugins to what the
// server stores.
//
// A kind that claims a plugin is kept only when the digest it names is a stored version
// of that kind and the plugin is offered to the registering credential, and it is then
// described by the stored manifest: the registration's own variables, flags and metadata
// are discarded.  Any stored version is accepted, not only the enabled one, because
// during a rollout some ingesters are still on the previous version and dropping their
// kind would stop their runners.
//
// A claim that does not hold drops that kind from the registration, with the reason, and
// leaves the rest of it alone.  With no plugin store every such claim is dropped: there
// is nothing to check one against.
func (a *API) vetPluginKinds(credential uuid.UUID, kinds []dynamic.RunnerDefinition) (kept []dynamic.RunnerDefinition, dropped []string, err error) {
	kept = make([]dynamic.RunnerDefinition, 0, len(kinds))
	for _, rd := range kinds {
		src := pluginSource(rd)
		if src == nil {
			kept = append(kept, rd)
			continue
		}
		why := ``
		var pv PluginVersion
		switch {
		case a.plugins == nil:
			why = `this server holds no plugins`
		case !dynamic.ValidPluginDigest(src.Digest):
			why = `it names no plugin version`
		default:
			var p Plugin
			if pv, err = a.plugins.PluginVersion(src.Digest); errors.Is(err, ErrNotFound) {
				why = `no such plugin version is stored`
			} else if err != nil {
				return nil, nil, err
			} else if pv.Kind != rd.Kind {
				why = fmt.Sprintf("that plugin version is for kind %s", pv.Kind)
			} else if p, err = a.plugins.Plugin(pv.Kind); errors.Is(err, ErrNotFound) {
				why = `no such plugin is stored`
			} else if err != nil {
				return nil, nil, err
			} else if !p.OfferedTo(credential) {
				why = `the plugin is not offered to this credential`
			}
		}
		if why != `` {
			dropped = append(dropped, fmt.Sprintf("%s: %s", rd.Kind, why))
			continue
		}
		kept = append(kept, PluginPrototype(pv))
	}
	return kept, dropped, nil
}

// RunningPluginVersion is the ingester records that say they are running one version of a
// plugin, by its digest.  It is what each said when it last registered, connected or not.
func RunningPluginVersion(ps PluginStore, digest string) (keys []IngesterKey, err error) {
	rows, err := ps.PluginReports()
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if slices.ContainsFunc(row.Report.Plugins, func(st dynamic.PluginStatus) bool {
			return st.Digest == digest && st.State == dynamic.PluginLoaded
		}) {
			keys = append(keys, row.Key())
		}
	}
	return
}

// RemovePluginVersion deletes one stored version for a management interface.
//
// A version that is not the enabled one can still be running: an ingester that refused
// the version enabled after it, or has not polled since, goes on with the one it had.
// This server holds an ingester to the versions it stores, see vetPluginKinds, so taking
// that version away has the ingester lose the kind and stop the kind's runners.  It is
// refused with ErrPluginInUse while any ingester reports running it.
//
// force deletes it all the same.  An ingester that has gone for good goes on being
// counted by its last report, and must not hold a version for ever.  force changes
// nothing about the enabled version or a plugin's last one, which PluginStore refuses.
func RemovePluginVersion(ps PluginStore, digest string, force bool) error {
	pv, err := ps.PluginVersion(digest)
	if err != nil {
		return err
	}
	p, err := ps.Plugin(pv.Kind)
	if err != nil {
		return err
	}
	versions, err := ps.PluginVersions()
	if err != nil {
		return err
	}
	last := !slices.ContainsFunc(versions, func(v PluginVersion) bool { return v.Kind == pv.Kind && v.Digest != digest })
	// the two refusals force cannot lift are the store's to word, and come first so that
	// nobody is told of an override that would not help
	if !force && !last && p.Enabled != digest {
		running, err := RunningPluginVersion(ps, digest)
		if err != nil {
			return err
		} else if len(running) > 0 {
			return fmt.Errorf("%w: %d ingester(s) are running version %s of %s and would stop its runners",
				ErrPluginInUse, len(running), pv.Version, pv.Kind)
		}
	}
	return ps.DeletePluginVersion(digest)
}

// RemovePlugin deletes a plugin and its versions for a management interface.
//
// A plugin that runners depend on is refused with ErrPluginInUse unless withRunners is
// set, in which case those runners are deleted first.  A runner depends on the plugin
// when it is of the plugin's kind and no ingester on its credential has the kind compiled
// in: with the plugin gone its kind could never be delivered again.  Runners whose kind
// is also compiled in on their credential are left, they have somewhere to run.  An
// ingester that runs the plugin in place of an older compiled-in kind counts as having it,
// see dynamic.PluginStatus.CompiledVersion.
//
// A runner bound to no credential runs nowhere, with or without the plugin.  It is left
// while any ingester has the kind compiled in, since it can be bound to that one's.
//
// The two stores are separate, so this cannot be one transaction.  The runners go first
// and the plugin last, which makes a call that failed part way safe to repeat.
func RemovePlugin(s Store, ps PluginStore, kind string, withRunners bool) (deleted int, err error) {
	if _, err = ps.Plugin(kind); err != nil {
		return 0, err
	}
	runners, err := s.Runners()
	if err != nil {
		return 0, err
	}
	ings, err := s.KindIngesters(kind)
	if err != nil {
		return 0, err
	}
	compiled := map[uuid.UUID]bool{} // credentials with a compiled-in registration of the kind
	for _, ing := range ings {
		defs, err := s.IngesterKinds(ing.Key())
		if err != nil {
			return 0, err
		}
		for _, rd := range defs {
			if rd.Kind == kind && pluginSource(rd) == nil {
				compiled[ing.Credential] = true
			}
		}
	}
	// where the plugin has taken a compiled-in kind's place the registration is the plugin's,
	// and what it stands in for is in the ingester's report on it
	reports, err := ps.PluginReports()
	if err != nil {
		return 0, err
	}
	for _, row := range reports {
		if slices.ContainsFunc(row.Report.Plugins, func(st dynamic.PluginStatus) bool {
			return st.Kind == kind && st.State == dynamic.PluginLoaded && st.CompiledVersion != ``
		}) {
			compiled[row.Credential] = true
		}
	}
	var stranded []uuid.UUID
	for _, rd := range runners {
		if rd.Kind != kind || compiled[rd.CredentialID] || (rd.CredentialID == uuid.Nil() && len(compiled) > 0) {
			continue
		}
		stranded = append(stranded, rd.UUID)
	}
	if len(stranded) > 0 && !withRunners {
		return 0, fmt.Errorf("%w: %d runner(s) of %s could not run without it", ErrPluginInUse, len(stranded), kind)
	}
	for _, id := range stranded {
		if err = s.DeleteRunner(id); err != nil && !errors.Is(err, ErrNotFound) {
			return deleted, err
		}
		deleted++
	}
	return deleted, ps.DeletePlugin(kind)
}
