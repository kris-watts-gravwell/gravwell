/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package types

import "time"

// A delivered ingester plugin is code that Gravwell stores and hands to the ingesters that ask for it.
// Gravwell never runs one, and it doesn't decide whether an ingester does: each ingester checks a plugin
// against its own configuration. What is decided here is which stored version is current, and which
// credentials' ingesters are offered it.

// IngesterPlugin is a delivered plugin across its versions. There is one plugin for each kind.
type IngesterPlugin struct {
	Kind string
	// ID is the plugin's own name for itself, from its manifest.
	ID string
	// EnabledDigest is the version ingesters are offered. It is "" while the plugin is disabled.
	EnabledDigest string
	// OfferAll offers the plugin to every credential.
	OfferAll bool
	// CredentialIDs are the credentials the plugin is offered to while OfferAll is false.
	// Empty then means it is offered to no one.
	CredentialIDs []string
	// Icon is the enabled version's icon, or the highest stored version's while the plugin is disabled.
	// See IngesterPluginVersion.Icon.
	Icon string
	// Version counts how often the record was stored. It isn't a version of the plugin's code.
	Version int64
}

// Enabled reports whether the plugin has a version that ingesters are offered.
func (p IngesterPlugin) Enabled() bool {
	return p.EnabledDigest != ``
}

// IngesterPluginPatch is the request to change a plugin. Only the fields that are set change.
type IngesterPluginPatch struct {
	// EnabledDigest is the version to enable. Set it to nil to disable the plugin.
	EnabledDigest Optional[*string]  `json:",omitzero"`
	OfferAll      Optional[bool]     `json:",omitzero"`
	CredentialIDs Optional[[]string] `json:",omitzero"`
	// Version makes the update conditional: it is refused unless the plugin is still at this version.
	// 0 applies the update to whatever is stored.
	Version int64 `json:",omitzero"`
}

// IngesterPluginListResponse is one page of plugins.
type IngesterPluginListResponse = ListResponse[IngesterPlugin]

// IngesterPluginVersion is one stored version of a delivered plugin.
type IngesterPluginVersion struct {
	Kind     string
	PluginID string
	// Version is the plugin's own version, as major.minor.point.
	Version string
	// Digest identifies the version: the SHA-256 of its manifest, as lowercase hex.
	Digest string
	Engine string
	API    int
	// Size is all of the version's files together, in bytes.
	Size int64
	// Icon is an SVG image, which Gravwell rebuilt from the uploaded one to hold plain shapes and nothing else.
	Icon string
	// Signed is true if the version has a signature. It doesn't mean that an ingester trusts it.
	Signed bool
	// KeyID is the key the signature names. It is "" if the version has no signature.
	KeyID      string
	Enabled    bool
	UploadedAt time.Time
}

// IngesterPluginVersionListResponse is one page of plugin versions.
type IngesterPluginVersionListResponse = ListResponse[IngesterPluginVersion]

// States of an IngesterPluginStatus.
const (
	// IngesterPluginLoaded means the ingester runs the plugin.
	IngesterPluginLoaded = `loaded`
	// IngesterPluginRefused means the ingester didn't load the plugin. Error says why.
	IngesterPluginRefused = `refused`
	// IngesterPluginSuperseded means the ingester has the kind compiled in at an equal or higher version, and runs that.
	IngesterPluginSuperseded = `superseded`
)

// IngesterPluginReport is what an ingester says about delivered plugins under one credential.
type IngesterPluginReport struct {
	Engine  string
	APIs    []int
	Plugins []IngesterPluginStatus
}

// IngesterPluginStatus is what one ingester did with one plugin version.
type IngesterPluginStatus struct {
	Kind     string
	PluginID string
	Version  string
	Digest   string
	State    string
	// Error is why the ingester refused the plugin, in its own words.
	Error string
	// CompiledVersion is the version of the ingester's compiled-in plugin of the same kind.
	// For a superseded plugin it is what runs instead, and is also "" if that plugin declares
	// no version.  For a loaded one it is what runs again if the plugin goes, and "" means
	// the ingester has no such plugin.
	CompiledVersion string
	// Trusted is true if a key listed in the ingester's own configuration signed the plugin.
	Trusted bool
	KeyID   string
}

// Reasons of an IngesterPluginError.
const (
	IngesterPluginInvalidArchive   = `invalid_archive`
	IngesterPluginTooLarge         = `too_large`
	IngesterPluginInvalidSignature = `invalid_signature`
	IngesterPluginInvalidManifest  = `invalid_manifest`
	IngesterPluginInvalidLicense   = `invalid_license`
	IngesterPluginInvalidIcon      = `invalid_icon`
	// IngesterPluginUnpinnedSource means the script, license or icon isn't the one the manifest names.
	IngesterPluginUnpinnedSource = `unpinned_source`
	IngesterPluginConflict       = `conflict`
	IngesterPluginInUse          = `in_use`
	IngesterPluginInvalidRequest = `invalid_request`
	// IngesterPluginConfigOff means the webserver has dynamic ingester configuration turned off.
	IngesterPluginConfigOff = `ingester_config_off`
	// IngesterPluginsOff means the webserver configures ingesters but doesn't hold plugins.
	IngesterPluginsOff = `plugins_off`
)

// IngesterPluginError is the body of a refused request about delivered plugins.
type IngesterPluginError struct {
	// Error is what was wrong, in English.
	Error string
	// Reason is which kind of refusal it is, one of the constants above.
	Reason string
}
