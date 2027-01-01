/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package manifest reads and checks what a JavaScript ingester plugin declares about
// itself: its kind and version, the configuration it takes, the hosts it may call, the
// tags it writes to and the digests of its files.
//
// It is separate from the package that runs plugins so that something which only stores
// or distributes them, a webserver, can check one with exactly the code an ingester uses
// and without carrying the engine.  Nothing here evaluates a plugin.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/ingest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingesters/version"
)

const (
	// Schema is the manifest format this package reads.
	Schema = 1

	// APIVersion is the version of the JavaScript API a plugin host built from this tree
	// offers.  A manifest names the version it was written against.
	APIVersion = 1

	// Engine names what runs a plugin of this kind, for whoever has to match plugins to
	// the ingesters that can run them.
	Engine = `quickjs`

	// MaxSourceSize is the largest plugin source that will be loaded.
	MaxSourceSize = 4 * 1024 * 1024
	// MaxManifestSize is the largest manifest that will be parsed.
	MaxManifestSize = 1024 * 1024

	// MinMemoryMB is the least JavaScript heap a plugin can be given.
	MinMemoryMB = 8

	// maxKind is what a webserver can store: the kind is the ID of the plugin's record.
	maxKind = 100

	maxStreams   = 128
	maxVariables = 256
	maxHosts     = 64
)

// the values every plugin takes whatever its manifest declares, by the names they have in
// a configuration
const (
	NameIngesterUUID = `Ingester-UUID`
	NameTagName      = `Tag-Name`
	NameTagPrefix    = `Tag-Prefix`
)

// the types a config variable may have, the same names the dynamic config system uses
const (
	TypeBool        = `bool`
	TypeInt         = `int`
	TypeUint        = `uint`
	TypeFloat       = `float`
	TypeString      = `string`
	TypeSecret      = `secret`
	TypeStringSlice = `[]string`
)

var (
	ErrManifest    = errors.New("invalid plugin manifest")
	ErrPinMismatch = errors.New("plugin file does not match the manifest")

	// kinds and variable names are written into config files unquoted, this is what the
	// config loader and the dynamic config system both accept there
	identRx = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	// a stream becomes the last part of a tag
	streamRx = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	shaRx    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// an entry in allowedHosts: an optional "*." and then labels, each of which is
	// literal text, a {Variable}, or both; or one {host:Variable} standing alone
	hostLabelRx   = regexp.MustCompile(`^([A-Za-z0-9-]|\{[A-Za-z_][A-Za-z0-9_-]*\})+$`)
	hostWholeRx   = regexp.MustCompile(`^\{host:([A-Za-z_][A-Za-z0-9_-]*)\}$`)
	placeholderRx = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_-]*)\}`)
)

// Manifest describes a plugin: what it is, what configuration it takes, which hosts it
// may talk to and which tags it writes to.  It also pins the plugin's other files by
// digest, which makes the manifest the one thing that has to be trusted.
type Manifest struct {
	Schema int `json:"schema"`
	// API is the version of the JavaScript API the plugin was written against.
	API int `json:"api,omitempty"`
	// Kind is the config section name and the dynamic configuration kind.
	Kind string `json:"kind"`
	// ID is the ingester ID, by convention <name>.ingesters.gravwell.io.
	ID string `json:"id"`
	// Version is the plugin's own version, major.minor.point.
	Version string `json:"version"`
	// Description is one sentence on what the plugin collects.
	Description string `json:"description,omitempty"`
	// SHA256 is the hex SHA-256 of the plugin source.
	SHA256 string `json:"sha256"`
	// LicenseSHA256 and IconSHA256 are the same for the plugin's license and icon.  Both
	// are part of every plugin, and what a signature vouches for includes them.
	LicenseSHA256 string `json:"licenseSHA256"`
	IconSHA256    string `json:"iconSHA256"`
	// Streams are the kinds of entry the plugin emits, and what it names in gw.emit.  Each
	// is written to the tag <prefix>-<stream> unless StreamTags or a Tag-Name says
	// otherwise.
	Streams []string `json:"streams"`
	// StreamTags gives the last part of the tag for a stream whose tag is not named after
	// it, so {"incidents": "itsm", "problems": "itsm"} writes both streams to
	// <prefix>-itsm.  It is how a plugin with many datasets keeps a tag per family of
	// them: entries that share a tag are told apart by an enumerated value the plugin
	// attaches, by convention _source.
	StreamTags map[string]string `json:"streamTags,omitempty"`
	// StreamsFrom, when set, names a []string config variable that says which of the
	// streams an instance uses.  Every value that variable may take has to be a stream.
	// An instance then has tags for the streams it selected and no others, which is what
	// lets one whose selection is written to a single tag be given a Tag-Name.
	StreamsFrom string `json:"streamsFrom,omitempty"`
	// DefaultTagPrefix is the tag prefix used when the configuration sets neither
	// Tag-Name nor Tag-Prefix.
	DefaultTagPrefix string `json:"defaultTagPrefix"`
	// DefaultUUID is the ingester UUID an instance gets when its configuration names none.
	// It is required, and should be a UUID made up for this plugin and no other.
	DefaultUUID string `json:"defaultUUID"`
	// DefaultIntervalSeconds is how long the host waits before the next poll when poll
	// returns nothing.  Zero means one minute.
	DefaultIntervalSeconds int `json:"defaultIntervalSeconds,omitempty"`
	// Config is the configuration the plugin takes.
	Config []Variable `json:"config,omitempty"`
	// HTTP is what the plugin may do with the HTTP client.
	HTTP HTTPManifest `json:"http"`
	// Limits are the resources the plugin asks for, the host caps every one of them.
	Limits Limits `json:"limits"`
	// Docs are links to documentation, shown next to the kind.
	Docs []dynamic.DocLink `json:"docs,omitempty"`

	// digest is the SHA-256 of the manifest as it was parsed.  Two manifests are the
	// same manifest when this matches, the script they pin being the same is not enough:
	// the hosts, streams and limits are in here, not in the script.
	digest string
}

// Digest returns the hex SHA-256 of the manifest bytes this Manifest was parsed from.
func (m *Manifest) Digest() string { return m.digest }

// TagSuffix returns the last part of the tag a stream is written to: what StreamTags
// gives it, or the stream's own name.
func (m *Manifest) TagSuffix(stream string) string {
	if suffix, ok := m.StreamTags[stream]; ok {
		return suffix
	}
	return stream
}

// Variable is one configuration value a plugin takes.
type Variable struct {
	// Name is the name in a config file, such as Api-Key.  A plugin reads it as
	// gw.config.Api_Key.
	Name string `json:"name"`
	// Type is one of bool, int, uint, float, string, secret and []string.
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	// Default is the value used when the configuration does not set one.  A secret
	// cannot have a default.
	Default any `json:"default,omitempty"`
	// Enum lists every value a string, or each entry of a []string, may take.
	Enum []string `json:"enum,omitempty"`
	// Min and Max bound a numeric value.
	Min *float64 `json:"min,omitempty"`
	Max *float64 `json:"max,omitempty"`
	// RequiredWhen makes the variable required only while another holds one of a set of
	// values.
	RequiredWhen *dynamic.Condition `json:"requiredWhen,omitempty"`
}

// HTTPManifest is what a plugin may do with the HTTP client.
type HTTPManifest struct {
	// AllowedHosts are the hosts the plugin may send requests to.  An entry is a host
	// name, optionally followed by :port, and may start with "*." to cover every
	// subdomain.  A label may refer to a string config variable as {Name}, so
	// "{Tenant}.example.com", and an entry may be {host:Name} alone, which is the host
	// and port of a variable holding a URL or a host.  Without a port an entry covers
	// only the default port of the scheme.
	AllowedHosts []string `json:"allowedHosts"`
	// TimeoutSeconds is the default and the most a single request may take.
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	// MaxResponseBytes is the largest response body the plugin will be handed.
	MaxResponseBytes int64 `json:"maxResponseBytes,omitempty"`
}

// Limits are the resources a plugin asks for.  Zero means the host default.
type Limits struct {
	// MemoryMB is the JavaScript heap the plugin may use.
	MemoryMB int `json:"memoryMB,omitempty"`
	// SliceSeconds is how long plugin code may run without returning to the host.
	SliceSeconds int `json:"sliceSeconds,omitempty"`
	// TickSeconds is how long one poll may take from start to finish, waits included.
	TickSeconds int `json:"tickSeconds,omitempty"`
}

// Plugin is a manifest and the source it pins, checked against each other.
type Plugin struct {
	Manifest *Manifest
	Source   string
}

// Digest returns the hex SHA-256 of one of a plugin's files, which is what goes in a
// manifest.
func Digest(file []byte) string {
	sum := sha256.Sum256(file)
	return hex.EncodeToString(sum[:])
}

// CheckPin checks one of a plugin's files against the digest the manifest pins it by.
func (m *Manifest) CheckPin(name string, file []byte, pin string) error {
	if got := Digest(file); subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
		return fmt.Errorf("%w: %s is %s, the manifest pins %s", ErrPinMismatch, name, got, pin)
	}
	return nil
}

// Load parses a manifest, checks it, and checks the source against the digest it pins.
// Nothing in the source is evaluated here, and a source that does not match the pin
// never is.  The license and icon are not needed to run a plugin and are not checked
// here, the bundle package holds a whole plugin to its manifest.
func Load(manifestJSON, source []byte) (*Plugin, error) {
	m, err := Parse(manifestJSON)
	if err != nil {
		return nil, err
	}
	if len(source) == 0 {
		return nil, errors.New("empty plugin source")
	} else if len(source) > MaxSourceSize {
		return nil, fmt.Errorf("plugin source is %d bytes, the limit is %d", len(source), MaxSourceSize)
	}
	if err = m.CheckPin(`plugin.js`, source, m.SHA256); err != nil {
		return nil, err
	}
	return &Plugin{Manifest: m, Source: string(source)}, nil
}

// Parse parses and validates a manifest.  A member it does not know is an error:
// a manifest decides what a plugin is allowed to do, so a misspelled restriction must not
// be read as no restriction.
func Parse(b []byte) (*Manifest, error) {
	if len(b) > MaxManifestSize {
		return nil, fmt.Errorf("%w: %d bytes, the limit is %d", ErrManifest, len(b), MaxManifestSize)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber() // a default keeps the text it was written as until its type is known
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrManifest, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after the manifest", ErrManifest)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrManifest, err)
	}
	m.digest = Digest(b)
	return &m, nil
}

func (m *Manifest) validate() (err error) {
	if m.Schema != Schema {
		return fmt.Errorf("schema %d is not supported, this host reads schema %d", m.Schema, Schema)
	}
	if m.API == 0 {
		m.API = APIVersion
	}
	if m.API != APIVersion {
		return fmt.Errorf("api %d is not offered, this host offers api %d", m.API, APIVersion)
	}
	if !identRx.MatchString(m.Kind) {
		return fmt.Errorf("kind %q is not a valid config section name", m.Kind)
	} else if len(m.Kind) > maxKind {
		return fmt.Errorf("the kind name is %d characters, the limit is %d", len(m.Kind), maxKind)
	}
	if m.ID == `` || strings.ContainsAny(m.ID, " \t\r\n") {
		return fmt.Errorf("id %q is missing or contains whitespace", m.ID)
	}
	if _, err = version.Parse(m.Version); err != nil {
		return fmt.Errorf("version %q: %w", m.Version, err)
	}
	// The version is what decides between this plugin and a compiled-in one of the same
	// kind, and between two versions of itself, and those comparisons are made on the
	// form the dynamic configuration system carries a version in.  A version that form
	// cannot hold, a part too large for it, would compare as no version at all.
	if _, err = types.ParseCanonicalVersion(m.Version); err != nil {
		return fmt.Errorf("version %q: each part has to fit in 32 bits", m.Version)
	}
	for _, pin := range []struct{ name, digest string }{
		{`sha256`, m.SHA256}, {`licenseSHA256`, m.LicenseSHA256}, {`iconSHA256`, m.IconSHA256},
	} {
		if !shaRx.MatchString(pin.digest) {
			return fmt.Errorf("%s must be 64 lower case hex digits", pin.name)
		}
	}
	// required: without it an instance configured with no Ingester-UUID has no identity
	// to keep its state under, and the error for that turns up far from its cause
	if _, err = uuid.Parse(m.DefaultUUID); err != nil {
		return fmt.Errorf("defaultUUID %q: %w", m.DefaultUUID, err)
	}
	if m.DefaultIntervalSeconds < 0 || m.DefaultIntervalSeconds > 86400 {
		return fmt.Errorf("defaultIntervalSeconds %d is outside 0 to 86400", m.DefaultIntervalSeconds)
	}
	if err = m.Limits.validate(); err != nil {
		return err
	}
	if err = ingest.CheckTag(m.DefaultTagPrefix); err != nil {
		return fmt.Errorf("defaultTagPrefix %q: %w", m.DefaultTagPrefix, err)
	}
	if len(m.Streams) == 0 {
		return errors.New("at least one stream is required")
	} else if len(m.Streams) > maxStreams {
		return fmt.Errorf("%d streams, the limit is %d", len(m.Streams), maxStreams)
	}
	seen := make(map[string]bool, len(m.Streams))
	for _, s := range m.Streams {
		if !streamRx.MatchString(s) {
			return fmt.Errorf("stream %q must be lower case letters, digits and dashes", s)
		} else if seen[s] {
			return fmt.Errorf("stream %q is listed twice", s)
		}
		seen[s] = true
		if err = ingest.CheckTag(m.DefaultTagPrefix + `-` + s); err != nil {
			return fmt.Errorf("stream %q does not make a valid tag: %w", s, err)
		}
	}
	for _, s := range slices.Sorted(maps.Keys(m.StreamTags)) {
		suffix := m.StreamTags[s]
		if !seen[s] {
			return fmt.Errorf("streamTags names %q, which is not a stream", s)
		} else if !streamRx.MatchString(suffix) {
			return fmt.Errorf("streamTags gives stream %q the tag part %q, which must be lower case letters, digits and dashes", s, suffix)
		} else if err = ingest.CheckTag(m.DefaultTagPrefix + `-` + suffix); err != nil {
			return fmt.Errorf("streamTags gives stream %q a tag that is not valid: %w", s, err)
		}
	}
	if len(m.Config) > maxVariables {
		return fmt.Errorf("%d config variables, the limit is %d", len(m.Config), maxVariables)
	}
	names := make(map[string]bool, len(m.Config))
	for i := range m.Config {
		v := &m.Config[i]
		if err = v.validate(); err != nil {
			return fmt.Errorf("config variable %q: %w", v.Name, err)
		}
		// config names are matched without regard to case or to dash against underscore
		key := FoldName(v.Name)
		if names[key] {
			return fmt.Errorf("config variable %q is declared twice", v.Name)
		}
		names[key] = true
		switch key {
		case FoldName(NameIngesterUUID), FoldName(NameTagName), FoldName(NameTagPrefix):
			return fmt.Errorf("config variable %q is provided by the host and cannot be declared", v.Name)
		}
	}
	for i := range m.Config {
		if rw := m.Config[i].RequiredWhen; rw != nil {
			if !names[FoldName(rw.Field)] {
				return fmt.Errorf("config variable %q is required when %q is set, which is not declared", m.Config[i].Name, rw.Field)
			} else if len(rw.Values) == 0 {
				return fmt.Errorf("config variable %q has a requiredWhen with no values", m.Config[i].Name)
			}
		}
	}
	if m.StreamsFrom != `` {
		v := m.Lookup(m.StreamsFrom)
		switch {
		case v == nil:
			return fmt.Errorf("streamsFrom names %q, which is not a config variable", m.StreamsFrom)
		case v.Type != TypeStringSlice || len(v.Enum) == 0:
			return fmt.Errorf("streamsFrom names %q, which must be a []string with an enum", m.StreamsFrom)
		}
		for _, e := range v.Enum {
			if !seen[e] {
				return fmt.Errorf("streamsFrom names %q, whose value %q is not a stream", m.StreamsFrom, e)
			}
		}
	}
	if err = m.HTTP.validate(m); err != nil {
		return err
	}
	for _, d := range m.Docs {
		if d.Name == `` || !strings.HasPrefix(d.Link, `https://`) {
			return fmt.Errorf("doc link %q must have a name and an https link", d.Name)
		}
	}
	return nil
}

func (l Limits) validate() error {
	// the engine takes a few megabytes before a script has run, a heap smaller than
	// MinMemoryMB would leave nothing for the plugin
	if l.MemoryMB != 0 && (l.MemoryMB < MinMemoryMB || l.MemoryMB > 4096) {
		return fmt.Errorf("limits.memoryMB %d is outside %d to 4096", l.MemoryMB, MinMemoryMB)
	} else if l.SliceSeconds < 0 || l.SliceSeconds > 3600 {
		return fmt.Errorf("limits.sliceSeconds %d is outside 0 to 3600", l.SliceSeconds)
	} else if l.TickSeconds < 0 || l.TickSeconds > 86400 {
		return fmt.Errorf("limits.tickSeconds %d is outside 0 to 86400", l.TickSeconds)
	}
	return nil
}

func (h HTTPManifest) validate(m *Manifest) error {
	if len(h.AllowedHosts) > maxHosts {
		return fmt.Errorf("%d allowed hosts, the limit is %d", len(h.AllowedHosts), maxHosts)
	}
	if h.TimeoutSeconds < 0 || h.TimeoutSeconds > 3600 {
		return fmt.Errorf("http.timeoutSeconds %d is outside 0 to 3600", h.TimeoutSeconds)
	}
	if h.MaxResponseBytes < 0 {
		return fmt.Errorf("http.maxResponseBytes %d is negative", h.MaxResponseBytes)
	}
	for _, pat := range h.AllowedHosts {
		refs, err := checkHostPattern(pat)
		if err != nil {
			return fmt.Errorf("allowed host %q: %w", pat, err)
		}
		for _, ref := range refs {
			v := m.Lookup(ref)
			if v == nil {
				return fmt.Errorf("allowed host %q refers to %q, which is not a config variable", pat, ref)
			} else if v.Type != TypeString {
				// a host is not a secret, and a secret must not be put where it ends up
				// in a refusal message
				return fmt.Errorf("allowed host %q refers to %q, which is a %s and not a string", pat, ref, v.Type)
			}
		}
	}
	return nil
}

// checkHostPattern checks the form of an allowedHosts entry and returns the config
// variables it refers to.
func checkHostPattern(pat string) (refs []string, err error) {
	if pat == `` {
		return nil, errors.New("empty")
	}
	if sm := hostWholeRx.FindStringSubmatch(pat); sm != nil {
		return []string{sm[1]}, nil
	}
	host, port, hasPort := strings.Cut(pat, `:`)
	if strings.HasPrefix(pat, `[`) {
		return nil, errors.New("an IPv6 literal is not accepted here, use {host:Variable}")
	}
	if hasPort {
		if err = checkPort(port); err != nil {
			return nil, err
		}
	}
	host = strings.TrimPrefix(host, `*.`)
	if host == `` {
		return nil, errors.New("no host")
	}
	labels := strings.Split(host, `.`)
	if len(labels) < 2 {
		// "*" alone and "*.com" style entries end up here too: one label is either a
		// bare wildcard or an unqualified name, and neither names a place
		return nil, errors.New("a host must have at least two labels")
	}
	for _, l := range labels {
		if !hostLabelRx.MatchString(l) {
			return nil, fmt.Errorf("label %q is not valid", l)
		}
		for _, sm := range placeholderRx.FindAllStringSubmatch(l, -1) {
			refs = append(refs, sm[1])
		}
	}
	// the registrable end of the name has to be literal: "{Tenant}.example.com" pins the
	// plugin to example.com, "api.{Domain}" and "{A}.{B}" pin it to nothing
	if n := len(labels); strings.Contains(labels[n-1], `{`) || strings.Contains(labels[n-2], `{`) {
		return nil, errors.New("the last two labels must be literal, use {host:Variable} for a host that is entirely configured")
	}
	return refs, nil
}

func checkPort(p string) error {
	if p == `` || len(p) > 5 {
		return fmt.Errorf("port %q is not valid", p)
	}
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return fmt.Errorf("port %q is not valid", p)
		}
		n = n*10 + int(c-'0')
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("port %q is not valid", p)
	}
	return nil
}

func (v *Variable) validate() (err error) {
	if !identRx.MatchString(v.Name) {
		return errors.New("not a valid config name")
	}
	// a variable is carried as an exported struct member, the way a native plugin's
	// config is, and those start with an upper case letter
	if c := v.Name[0]; c < 'A' || c > 'Z' {
		return errors.New("a config name must start with an upper case letter")
	}
	switch v.Type {
	case TypeBool, TypeInt, TypeUint, TypeFloat, TypeString, TypeSecret, TypeStringSlice:
	default:
		return fmt.Errorf("type %q is not one of bool, int, uint, float, string, secret, []string", v.Type)
	}
	numeric := v.Type == TypeInt || v.Type == TypeUint || v.Type == TypeFloat
	if (v.Min != nil || v.Max != nil) && !numeric {
		return errors.New("min and max only apply to a number")
	}
	if v.Min != nil && v.Max != nil && *v.Min > *v.Max {
		return errors.New("min is above max")
	}
	if len(v.Enum) > 0 && v.Type != TypeString && v.Type != TypeStringSlice {
		return errors.New("an enum only applies to a string or a []string")
	}
	if v.Default != nil {
		if v.Type == TypeSecret {
			return errors.New("a secret cannot have a default, it would ship with every copy of the plugin")
		}
		// keep the default in the Go type the variable is carried as from here on
		if v.Default, err = v.Coerce(v.Default); err != nil {
			return fmt.Errorf("default: %w", err)
		}
		if v.Required {
			return errors.New("a variable with a default is never missing and cannot be required")
		}
	}
	return nil
}

// GoType is the Go type a variable of this type is carried as.
func (v *Variable) GoType() reflect.Type {
	switch v.Type {
	case TypeBool:
		return reflect.TypeFor[bool]()
	case TypeInt:
		return reflect.TypeFor[int64]()
	case TypeUint:
		return reflect.TypeFor[uint64]()
	case TypeFloat:
		return reflect.TypeFor[float64]()
	case TypeStringSlice:
		return reflect.TypeFor[[]string]()
	}
	return reflect.TypeFor[string]()
}

// Field is the name of the Go struct member, and of the gw.config property, a variable
// is carried as: the config name with its dashes turned into underscores.
func (v *Variable) Field() string { return strings.ReplaceAll(v.Name, `-`, `_`) }

// HostVariable reports whether an allowedHosts entry is a whole host taken from one
// variable, {host:Name}, and which variable that is.
func HostVariable(pattern string) (name string, ok bool) {
	if sm := hostWholeRx.FindStringSubmatch(pattern); sm != nil {
		return sm[1], true
	}
	return ``, false
}

// ExpandPlaceholders replaces each {Name} in an allowedHosts entry with what value
// returns for that name.
func ExpandPlaceholders(pattern string, value func(name string) string) string {
	return placeholderRx.ReplaceAllStringFunc(pattern, func(ph string) string {
		return value(ph[1 : len(ph)-1])
	})
}

// FoldName reduces a config name to the form names are compared in.
func FoldName(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, `_`, `-`))
}

// Lookup finds the variable a manifest declares under a name, compared the way config
// names are, or nil.
func (m *Manifest) Lookup(name string) *Variable {
	key := FoldName(name)
	for i := range m.Config {
		if FoldName(m.Config[i].Name) == key {
			return &m.Config[i]
		}
	}
	return nil
}

// DefaultInterval is how long the host waits before the next poll when poll says nothing.
func (m *Manifest) DefaultInterval() time.Duration {
	if m.DefaultIntervalSeconds > 0 {
		return time.Duration(m.DefaultIntervalSeconds) * time.Second
	}
	return time.Minute
}

// Metadata is the description of the plugin the dynamic configuration system shows next
// to its kind.  The icon is not in the manifest and so not in here, bundle.Package.Info
// adds it.
func (m *Manifest) Metadata() *dynamic.RunnerMetadata {
	return &dynamic.RunnerMetadata{
		Documentation: m.Docs,
		Version:       dynamic.Version(m.Version),
		Description:   m.Description,
	}
}

// RunnerDefinition returns the prototype that describes this plugin's kind to the dynamic
// configuration system: every variable it takes, with nothing filled in but defaults.
//
// It is built straight from the manifest.  A native plugin gets the same thing by
// reflection over its config struct, see dynamic.MapRunnerDefinition, and ConfigPrototype
// offers a manifest by that road too.  This one also carries what a struct cannot: the
// description of each variable.
func (m *Manifest) RunnerDefinition() (rd dynamic.RunnerDefinition, err error) {
	rd = dynamic.RunnerDefinition{
		Kind: m.Kind,
		// every plugin is a singleton: one configuration runs on exactly one ingester.
		// It is not a manifest's to choose, a plugin polls an API with a cursor and two
		// copies of it would ingest everything twice.
		Singleton: true,
		Metadata:  m.Metadata(),
		Variables: make([]dynamic.Variable, 0, len(m.Config)+2),
	}
	rd.Variables = append(rd.Variables,
		dynamic.Variable{Name: NameTagName, Type: TypeString,
			Description: `Write every entry to this tag.  Only valid when the streams in use are all written to one tag.`},
		dynamic.Variable{Name: NameTagPrefix, Type: TypeString,
			Description: fmt.Sprintf("Prefix of the tag each stream is written to, %q when not set.", m.DefaultTagPrefix)},
	)
	for i := range m.Config {
		v := &m.Config[i]
		dv := dynamic.Variable{
			Name:         v.Name,
			Type:         dynamic.ValueType(v.Type),
			Description:  v.Description,
			Required:     v.Required,
			Enum:         v.Enum,
			RequiredWhen: v.RequiredWhen,
			Value:        v.Default,
		}
		if err = dv.Validate(); err != nil {
			return rd, fmt.Errorf("config variable %q: %w", v.Name, err)
		}
		rd.Variables = append(rd.Variables, dv)
	}
	return rd, nil
}

// ConfigPrototype returns a zero value of a struct type made up from the manifest, laid
// out the way a native plugin's Config is: one exported member per variable, named as the
// config loader expects, tagged the way the dynamic configuration system reads.
//
// That makes a manifest usable everywhere a native config type is.  It can be handed to
// dynamic.Manager.RegisterKind as it stands, and a config file section can be loaded into
// a map of pointers to it; ConfigFromStruct turns the result into a Config.
//
// Bools and numbers are pointers, so that 0 and false can be told from a variable nobody
// set: a default is only applied to the second.  An empty string or list is not set.
func (m *Manifest) ConfigPrototype() any {
	return reflect.New(m.ConfigType()).Elem().Interface()
}

// ConfigType is the struct type ConfigPrototype returns a value of.
func (m *Manifest) ConfigType() reflect.Type {
	str := reflect.TypeFor[string]()
	fields := []reflect.StructField{
		{Name: `Ingester_UUID`, Type: str},
		{Name: `Tag_Name`, Type: str},
		{Name: `Tag_Prefix`, Type: str},
	}
	for i := range m.Config {
		v := &m.Config[i]
		var opts []string
		if v.Type == TypeSecret {
			opts = append(opts, `secret`)
		}
		if v.Required {
			opts = append(opts, `required`)
		}
		if len(v.Enum) > 0 && tagSafe(v.Enum...) {
			opts = append(opts, `enum=`+strings.Join(v.Enum, `|`))
		}
		if rw := v.RequiredWhen; rw != nil && tagSafe(append([]string{rw.Field}, rw.Values...)...) {
			opts = append(opts, `requiredif=`+rw.Field+`:`+strings.Join(rw.Values, `|`))
		}
		typ := v.GoType()
		switch v.Type {
		case TypeBool, TypeInt, TypeUint, TypeFloat:
			typ = reflect.PointerTo(typ)
		}
		f := reflect.StructField{Name: v.Field(), Type: typ}
		if len(opts) > 0 {
			f.Tag = reflect.StructTag(`dynamic:"` + strings.Join(opts, `,`) + `"`)
		}
		if v.Type == TypeSecret {
			f.Tag += ` json:"-"`
		}
		fields = append(fields, f)
	}
	return reflect.StructOf(fields)
}

// tagSafe reports whether values can be written into a struct tag option list, which has
// no way to escape its own separators.
func tagSafe(vals ...string) bool {
	for _, v := range vals {
		if strings.ContainsAny(v, "|,:\"\\`") || strings.TrimSpace(v) != v {
			return false
		}
	}
	return true
}

// Coerce turns a value that came out of JSON, a config file or a Go struct into the Go
// type this variable is carried as, and refuses one that does not fit.
func (v *Variable) Coerce(val any) (any, error) {
	switch v.Type {
	case TypeBool:
		switch x := val.(type) {
		case bool:
			return x, nil
		case string:
			switch strings.ToLower(strings.TrimSpace(x)) {
			case `true`, `yes`, `on`, `1`:
				return true, nil
			case `false`, `no`, `off`, `0`:
				return false, nil
			}
		}
	case TypeInt:
		if f, ok := ToFloat(val); ok && f == math.Trunc(f) && math.Abs(f) <= 1<<53 {
			return int64(f), nil
		}
	case TypeUint:
		if f, ok := ToFloat(val); ok && f == math.Trunc(f) && f >= 0 && f <= 1<<53 {
			return uint64(f), nil
		}
	case TypeFloat:
		if f, ok := ToFloat(val); ok && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return f, nil
		}
	case TypeString, TypeSecret:
		if s, ok := val.(string); ok {
			return s, nil
		}
	case TypeStringSlice:
		switch x := val.(type) {
		case []string:
			return append([]string(nil), x...), nil
		case string:
			return []string{x}, nil
		case []any:
			out := make([]string, 0, len(x))
			for _, e := range x {
				s, ok := e.(string)
				if !ok {
					return nil, fmt.Errorf("a %T is not a string", e)
				}
				out = append(out, s)
			}
			return out, nil
		}
	}
	return nil, fmt.Errorf("a %T is not a valid %s", val, v.Type)
}

// ToFloat reads a number out of the forms one arrives in.
func ToFloat(val any) (float64, bool) {
	switch x := val.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint64:
		return float64(x), true
	case uint32:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := json.Number(strings.TrimSpace(x)).Float64()
		return f, err == nil
	}
	return 0, false
}
