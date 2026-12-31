/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import "github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"

// The manifest lives in its own package, which has no engine in it, so that a webserver
// can check a plugin with the same code an ingester loads it with.  The names are kept
// here because everything that runs a plugin already spells them this way.

type (
	Manifest     = manifest.Manifest
	Variable     = manifest.Variable
	HTTPManifest = manifest.HTTPManifest
	Limits       = manifest.Limits
	Plugin       = manifest.Plugin
)

const (
	ManifestSchema  = manifest.Schema
	MaxSourceSize   = manifest.MaxSourceSize
	MaxManifestSize = manifest.MaxManifestSize
	MinMemoryMB     = manifest.MinMemoryMB

	TypeBool        = manifest.TypeBool
	TypeInt         = manifest.TypeInt
	TypeUint        = manifest.TypeUint
	TypeFloat       = manifest.TypeFloat
	TypeString      = manifest.TypeString
	TypeSecret      = manifest.TypeSecret
	TypeStringSlice = manifest.TypeStringSlice

	nameIngesterUUID = manifest.NameIngesterUUID
	nameTagName      = manifest.NameTagName
	nameTagPrefix    = manifest.NameTagPrefix
)

var (
	ErrManifest    = manifest.ErrManifest
	ErrPinMismatch = manifest.ErrPinMismatch
)

// Digest returns the hex SHA-256 of one of a plugin's files, which is what goes in a
// manifest.
func Digest(file []byte) string { return manifest.Digest(file) }

// Load parses a manifest, checks it, and checks the source against the digest it pins.
// Nothing in the source is evaluated here, and a source that does not match the pin
// never is.
func Load(manifestJSON, source []byte) (*Plugin, error) { return manifest.Load(manifestJSON, source) }

// ParseManifest parses and validates a manifest.
func ParseManifest(b []byte) (*Manifest, error) { return manifest.Parse(b) }

func foldName(s string) string { return manifest.FoldName(s) }
