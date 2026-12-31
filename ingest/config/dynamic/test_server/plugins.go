/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// The plugin half of the store.  It is the same struct as the rest so that one lock covers
// a kind's registrations and the plugin that may describe it, which is what lets Kind and
// Kinds apply server.DescribeKind to a consistent view of both.

// storedPlugin is one plugin version with its package.
type storedPlugin struct {
	version server.PluginVersion
	pkg     dynamic.PluginPackage
}

var _ server.PluginStore = (*Store)(nil)

func clonePackage(p dynamic.PluginPackage) dynamic.PluginPackage {
	return dynamic.PluginPackage{
		Manifest: bytes.Clone(p.Manifest), Source: bytes.Clone(p.Source),
		License: bytes.Clone(p.License), Icon: bytes.Clone(p.Icon), Signature: bytes.Clone(p.Signature),
	}
}

func clonePlugin(p server.Plugin) server.Plugin {
	p.Credentials = slices.Clone(p.Credentials)
	return p
}

// cloneVersion copies a version through JSON, the way every other definition in this store
// is copied, see the note on Store.
func cloneVersion(pv server.PluginVersion) (server.PluginVersion, error) {
	blob, err := encode(pv.Prototype)
	if err != nil {
		return pv, err
	}
	pv.Prototype, err = decode(blob)
	return pv, err
}

// AddPlugin takes an uploaded archive, checks it and stores it.
//
// The check is bundle.Open, the same call an ingester makes on what it is sent, so a
// plugin this accepts is one an ingester can read and one it refuses never reaches a
// store.  Nothing in the archive is evaluated and nothing is unpacked to disk.  Whether
// the plugin's signature is one to trust is not decided here: only an ingester's own
// configuration says which keys count, so the key a signature names is recorded for
// showing and for nothing else.
func (s *Store) AddPlugin(archive []byte) (stored server.PluginVersion, created bool, err error) {
	pkg, m, err := bundle.Open(archive)
	if err != nil {
		return stored, false, err
	}
	info, proto, keyID, err := pkg.Info(m)
	if err != nil {
		return stored, false, err
	}
	return s.PutPluginVersion(server.PluginVersion{PluginInfo: info, Prototype: proto, KeyID: keyID}, pkg.Wire())
}

// versionsLocked is every stored version.  The caller holds the lock.
func (s *Store) versionsLocked() []server.PluginVersion {
	out := make([]server.PluginVersion, 0, len(s.pluginVersions))
	for _, sp := range s.pluginVersions {
		out = append(out, sp.version)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if c := out[i].CanonicalVersion().Compare(out[j].CanonicalVersion()); c != 0 {
			return c < 0 // highest version first
		}
		return out[i].Digest < out[j].Digest
	})
	return out
}

// PutPluginVersion stores a version and its package, see server.PluginStore.
func (s *Store) PutPluginVersion(pv server.PluginVersion, pkg dynamic.PluginPackage) (stored server.PluginVersion, created bool, err error) {
	if pv, err = cloneVersion(pv); err != nil {
		return stored, false, err
	}
	s.mtx.Lock()
	defer s.mtx.Unlock()
	same, addSignature, err := server.CheckPluginVersion(s.versionsLocked(), pv)
	if err != nil {
		return stored, false, err
	}
	if same != nil {
		cur := s.pluginVersions[same.Digest]
		if addSignature {
			// the digest covers the manifest and, through its pins, the other files, so
			// the only thing that can differ is the signature being added
			cur.version.KeyID = pv.KeyID
			cur.pkg.Signature = bytes.Clone(pkg.Signature)
			s.pluginVersions[same.Digest] = cur
		}
		return cur.version, false, nil
	}
	pv.Uploaded = time.Now()
	s.pluginVersions[pv.Digest] = storedPlugin{version: pv, pkg: clonePackage(pkg)}
	if _, ok := s.plugins[pv.Kind]; !ok {
		s.plugins[pv.Kind] = server.Plugin{Kind: pv.Kind, ID: pv.ID, OfferAll: true}
	}
	return pv, true, nil
}

// PluginVersion is one stored version by digest.
func (s *Store) PluginVersion(digest string) (server.PluginVersion, error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	sp, ok := s.pluginVersions[digest]
	if !ok {
		return server.PluginVersion{}, fmt.Errorf("plugin version %s %w", digest, server.ErrNotFound)
	}
	return cloneVersion(sp.version)
}

// PluginPackage is a stored version's bytes.
func (s *Store) PluginPackage(digest string) (dynamic.PluginPackage, error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	sp, ok := s.pluginVersions[digest]
	if !ok {
		return dynamic.PluginPackage{}, fmt.Errorf("plugin version %s %w", digest, server.ErrNotFound)
	}
	return clonePackage(sp.pkg), nil
}

// PluginVersions is every stored version, by kind and then highest version first.
func (s *Store) PluginVersions() (out []server.PluginVersion, err error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	for _, pv := range s.versionsLocked() {
		if pv, err = cloneVersion(pv); err != nil {
			return nil, err
		}
		out = append(out, pv)
	}
	return
}

// DeletePluginVersion removes one version that is neither the enabled one nor the last.
func (s *Store) DeletePluginVersion(digest string) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	sp, ok := s.pluginVersions[digest]
	if !ok {
		return fmt.Errorf("plugin version %s %w", digest, server.ErrNotFound)
	}
	kind := sp.version.Kind
	if s.plugins[kind].Enabled == digest {
		return fmt.Errorf("%w: version %s of %s is the enabled one, enable another or disable the plugin first",
			server.ErrPluginInUse, sp.version.Version, kind)
	}
	// the last version is not removed on its own.  That would delete the plugin without
	// anybody asking what becomes of its runners, see server.RemovePlugin.
	var others int
	for _, other := range s.pluginVersions {
		if other.version.Kind == kind && other.version.Digest != digest {
			others++
		}
	}
	if others == 0 {
		return fmt.Errorf("%w: version %s is the only version of %s, delete the plugin instead",
			server.ErrPluginInUse, sp.version.Version, kind)
	}
	delete(s.pluginVersions, digest)
	return nil
}

// Plugins is every plugin's record, by kind.
func (s *Store) Plugins() (out []server.Plugin, err error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	for _, p := range s.plugins {
		out = append(out, clonePlugin(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return
}

// Plugin is one plugin's record.
func (s *Store) Plugin(kind string) (server.Plugin, error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	p, ok := s.plugins[kind]
	if !ok {
		return server.Plugin{}, fmt.Errorf("plugin %s %w", kind, server.ErrNotFound)
	}
	return clonePlugin(p), nil
}

// UpdatePlugin sets which version is enabled and whom the plugin is offered to.
func (s *Store) UpdatePlugin(p server.Plugin) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	cur, ok := s.plugins[p.Kind]
	if !ok {
		return fmt.Errorf("plugin %s %w", p.Kind, server.ErrNotFound)
	}
	if p.Enabled != `` {
		if sp, ok := s.pluginVersions[p.Enabled]; !ok || sp.version.Kind != p.Kind {
			return fmt.Errorf("version %s is not a stored version of %s: %w", p.Enabled, p.Kind, server.ErrNotFound)
		}
	}
	if slices.Contains(p.Credentials, uuid.Nil()) {
		return errors.New("a plugin cannot be offered to the nil credential")
	}
	cur.Enabled, cur.OfferAll = p.Enabled, p.OfferAll
	cur.Credentials = slices.Clone(p.Credentials)
	s.plugins[p.Kind] = cur
	return nil
}

// DeletePlugin removes a plugin and every version of it.
func (s *Store) DeletePlugin(kind string) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if _, ok := s.plugins[kind]; !ok {
		return fmt.Errorf("plugin %s %w", kind, server.ErrNotFound)
	}
	delete(s.plugins, kind)
	for digest, sp := range s.pluginVersions {
		if sp.version.Kind == kind {
			delete(s.pluginVersions, digest)
		}
	}
	return nil
}

// ReplacePluginReport records what one ingester record said about delivered plugins.
func (s *Store) ReplacePluginReport(key server.IngesterKey, report *dynamic.PluginReport) error {
	if err := key.Check(); err != nil {
		return fmt.Errorf("plugin report has %w", err)
	}
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if report == nil {
		delete(s.pluginReports, key)
		return nil
	}
	s.pluginReports[key] = server.PluginReportRow{
		Ingester: key.UUID, Credential: key.Credential, Updated: time.Now(),
		Report: dynamic.PluginReport{Engine: report.Engine, APIs: slices.Clone(report.APIs), Plugins: slices.Clone(report.Plugins)},
	}
	return nil
}

// PluginReports is every ingester record's report, by UUID and then credential.
func (s *Store) PluginReports() (out []server.PluginReportRow, err error) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	for _, row := range s.pluginReports {
		row.Report.APIs, row.Report.Plugins = slices.Clone(row.Report.APIs), slices.Clone(row.Report.Plugins)
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ingester != out[j].Ingester {
			return out[i].Ingester.String() < out[j].Ingester.String()
		}
		return out[i].Credential.String() < out[j].Credential.String()
	})
	return
}

// ForgetPluginIngester removes the reports made under one ingester UUID.
func (s *Store) ForgetPluginIngester(id uuid.UUID) error {
	if id == uuid.Nil() {
		return errors.New("no ingester UUID")
	}
	s.mtx.Lock()
	defer s.mtx.Unlock()
	for key := range s.pluginReports {
		if key.UUID == id {
			delete(s.pluginReports, key)
		}
	}
	return nil
}

// ForgetPluginCredential removes one credential's reports and takes it out of every
// plugin's offer list.  A list emptied this way stays empty, it does not become everyone.
func (s *Store) ForgetPluginCredential(credential uuid.UUID) error {
	if credential == uuid.Nil() {
		return errors.New("no credential")
	}
	s.mtx.Lock()
	defer s.mtx.Unlock()
	for key := range s.pluginReports {
		if key.Credential == credential {
			delete(s.pluginReports, key)
		}
	}
	for kind, p := range s.plugins {
		if i := slices.Index(p.Credentials, credential); i >= 0 {
			p.Credentials = slices.Delete(slices.Clone(p.Credentials), i, i+1)
			s.plugins[kind] = p
		}
	}
	return nil
}

// enabledLocked is the plugin version enabled for a kind and offered to a credential, or
// nil.  The caller holds the lock.
func (s *Store) enabledLocked(kind string, credential uuid.UUID) *server.PluginVersion {
	p, ok := s.plugins[kind]
	if !ok || p.Enabled == `` || !p.OfferedTo(credential) {
		return nil
	}
	sp, ok := s.pluginVersions[p.Enabled]
	if !ok {
		return nil
	}
	return &sp.version
}
