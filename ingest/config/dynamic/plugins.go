/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package dynamic

import (
	"regexp"

	"github.com/gravwell/gravwell/v4/client/types"
)

// A delivered plugin is code a webserver holds and an ingester runs: a manifest, the
// source, license and icon the manifest pins and, usually, a signature.  This file is what the two ends say
// to each other about them.  What a plugin is, and whether one may be run, is decided
// elsewhere: the wire carries a plugin as bytes and names it by a digest.
//
// Nothing here changes the protocol version.  An ingester that predates plugins never
// calls these methods, and a webserver that predates them answers that it does not know
// the method, which an ingester reads as "there are no plugins" and carries on.

const (
	// MethodListPlugins is called by an ingester to ask which plugins it should hold: the
	// versions that are enabled, offered to the credential it connected with, and written
	// for an engine and API it says it has.
	MethodListPlugins = `listPlugins`

	// MethodGetPlugin is called by an ingester to fetch one plugin version by its digest.
	// It is answered only for a version offered to the calling ingester's credential.
	MethodGetPlugin = `getPlugin`
)

// The states an ingester reports a plugin it was offered in.
const (
	// PluginLoaded says the ingester checked the plugin and is running its kind from it.
	PluginLoaded = `loaded`
	// PluginRefused says the ingester would not load it, and PluginStatus.Error says why.
	PluginRefused = `refused`
	// PluginSuperseded says the ingester has the same kind compiled in at a version that
	// is equal or higher, and runs that instead.  It is not a fault.
	PluginSuperseded = `superseded`
)

// PluginInfo names one version of one plugin.
//
// Digest is the identity: the hex SHA-256 of the manifest's bytes.  The manifest pins the
// other files, so two versions with one digest are the same plugin, and everything that stores,
// sends, caches or reports a plugin refers to it this way.  The other members are read out
// of the manifest for whoever has to choose or display one without parsing it.
type PluginInfo struct {
	Kind    string // the kind runners are configured under
	ID      string // what names the plugin across its versions
	Version string // the plugin's own version, major.minor.point
	Digest  string
	Engine  string `json:",omitempty"` // what runs it, see PluginReport.Engine
	API     int    `json:",omitempty"` // the engine API version it was written for
	Size    int    `json:",omitempty"` // all of its files together, in bytes
}

var pluginDigestRx = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidPluginDigest reports whether a string has the form of a plugin digest.
func ValidPluginDigest(s string) bool { return pluginDigestRx.MatchString(s) }

// CanonicalVersion is the plugin's version as something that can be compared.  A version
// that does not parse is the zero value, which is lower than every version there is.
func (pi PluginInfo) CanonicalVersion() types.CanonicalVersion { return Version(pi.Version) }

// PluginSource says a kind is run from a delivered plugin rather than from code compiled
// into the ingester, and which version of it.  It rides on a registration's metadata.
//
// It is the registering ingester's word.  A server that holds plugins checks the digest
// against what it stores and takes the kind's description from the manifest it holds
// rather than from the registration, so an ingester cannot misdescribe a plugin kind the
// way it can a compiled-in one.
type PluginSource struct {
	ID     string `json:"id,omitempty"`
	Digest string `json:"digest"`
}

// ListPluginsRequest asks for the plugins an ingester should hold.
type ListPluginsRequest struct {
	// Engine and APIs are what the ingester can run.  A plugin written for another
	// engine, or for an API version not listed, is not offered: the ingester could only
	// refuse it.
	Engine string
	APIs   []int `json:",omitempty"`
}

// PluginList is the answer to a ListPluginsRequest.
type PluginList struct {
	Plugins []PluginInfo `json:",omitempty"`
}

// GetPluginRequest asks for one plugin version.
type GetPluginRequest struct {
	Digest string
}

// PluginPackage is a plugin version as it is sent: its files, as bytes.  Only the
// signature is optional.
//
// The receiver believes none of it.  It checks that Manifest hashes to the digest it
// asked for, that the signature is one it trusts, and that Source, License and Icon are
// what the manifest pins, in that order and before anything is evaluated.
type PluginPackage struct {
	Manifest  []byte
	Source    []byte
	License   []byte
	Icon      []byte // SVG as its author wrote it, not yet safe to put in a page
	Signature []byte `json:",omitempty"`
}

// Size is all of the files together, in bytes.
func (p PluginPackage) Size() int {
	return len(p.Manifest) + len(p.Source) + len(p.License) + len(p.Icon) + len(p.Signature)
}

// PluginStatus is what became of one plugin an ingester was offered.
type PluginStatus struct {
	PluginInfo
	State string // PluginLoaded, PluginRefused or PluginSuperseded
	// Error is why a refused plugin was refused, and empty otherwise.
	Error string `json:",omitempty"`
	// CompiledVersion is the version of the compiled-in plugin of the same kind, and empty
	// when there is none to speak of.  Beside a superseded plugin it is what is being run
	// instead.  Beside a loaded one it is what the plugin has taken the place of, and what
	// runs again when the plugin goes; a compiled-in plugin that declares no version is
	// then 0.0.0, so that empty always means there is nothing to go back to.
	CompiledVersion string `json:",omitempty"`
	// Trusted says a key listed in the ingester's own configuration signed the plugin.
	// It is not "has a signature": a plugin signed by a key the ingester does not list is
	// not trusted, and a webserver, which cannot know what an ingester lists, records only
	// that a signature is there.  KeyID is the key the signature names, trusted or not,
	// and is empty for a plugin with no signature.
	Trusted bool   `json:",omitempty"`
	KeyID   string `json:",omitempty"`
}

// PluginReport is what an ingester says about delivered plugins when it registers: that it
// runs them at all, with what, and what became of each one it was offered.
//
// Like the kinds it travels with it is the complete set, and replaces whatever the server
// held for that ingester.  An ingester that does not take delivered plugins sends none,
// which is how a server tells "has not opted in" from "was offered nothing".
type PluginReport struct {
	Engine  string
	APIs    []int          `json:",omitempty"`
	Plugins []PluginStatus `json:",omitempty"`
}
