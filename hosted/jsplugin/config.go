/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

var ErrConfig = fmt.Errorf("%w for plugin", hosted.ErrInvalidConfigValue)

// Config is one instance's configuration of a plugin: the values the manifest's variables
// were given, checked against the manifest.  It stands where a native plugin's Config
// struct does and implements the same interfaces.
type Config struct {
	hosted.BaseConfig
	hosted.MultiTagConfig
	manifest *Manifest
	values   map[string]any // by the variable's field name, in the Go type it is carried as
}

var (
	_ hosted.Config               = (*Config)(nil)
	_ hosted.TagProvider          = (*Config)(nil)
	_ hosted.ConfigSanitizer      = (*Config)(nil)
	_ dynamic.MetadataProvider    = (*Config)(nil)
	_ interface{ Verify() error } = (*Config)(nil)
)

// NewConfig checks a set of values against a manifest and returns the configuration they
// make.  Values are keyed by variable name, Api-Key, and the host's own Ingester-UUID,
// Tag-Name and Tag-Prefix are accepted beside the ones the manifest declares.  Names are
// matched the way a config file matches them, without regard to case and with dashes and
// underscores interchangeable.  A value may be of the variable's own type or the text a
// config file would hold for it.
func NewConfig(m *Manifest, values map[string]any) (*Config, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	}
	c := &Config{manifest: m, values: make(map[string]any, len(m.Config))}
	seen := make(map[string]bool, len(values))
	for name, val := range values {
		key := foldName(name)
		if seen[key] {
			return nil, fmt.Errorf("%w %s: %q is set twice", ErrConfig, m.Kind, name)
		}
		seen[key] = true
		if val == nil {
			continue
		}
		if dst := c.hostMember(key); dst != nil {
			s, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("%w %s: %s must be a string", ErrConfig, m.Kind, name)
			}
			*dst = s
			continue
		}
		v := m.Lookup(name)
		if v == nil {
			return nil, fmt.Errorf("%w %s: %q is not a variable this plugin takes", ErrConfig, m.Kind, name)
		}
		cv, err := v.Coerce(val)
		if err != nil {
			// the value is left out of the message, it may be a secret
			return nil, fmt.Errorf("%w %s: %s: value is not a valid %s", ErrConfig, m.Kind, v.Name, v.Type)
		}
		c.values[v.Field()] = cv
	}
	if err := c.Verify(); err != nil {
		return nil, err
	}
	return c, nil
}

// hostMember returns where one of the values every plugin takes is kept.
func (c *Config) hostMember(folded string) *string {
	switch folded {
	case foldName(nameIngesterUUID):
		return &c.Ingester_UUID
	case foldName(nameTagName):
		return &c.Tag_Name
	case foldName(nameTagPrefix):
		return &c.Tag_Prefix
	}
	return nil
}

// ConfigFromDefinition builds a configuration from a populated runner definition, which
// is the form a configuration arrives in from the dynamic configuration system.
func ConfigFromDefinition(m *Manifest, rd dynamic.RunnerDefinition) (*Config, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	} else if rd.Kind != m.Kind {
		return nil, fmt.Errorf("%w %s: definition is for kind %q", ErrConfig, m.Kind, rd.Kind)
	}
	values := make(map[string]any, len(rd.Variables)+1)
	for _, v := range rd.Variables {
		if _, dup := values[v.Name]; dup {
			return nil, fmt.Errorf("%w %s: %q is set twice", ErrConfig, m.Kind, v.Name)
		}
		values[v.Name] = v.Value
	}
	if rd.UUID != uuid.Nil() {
		values[nameIngesterUUID] = rd.UUID.String()
	}
	return NewConfig(m, values)
}

// ConfigFromStruct builds a configuration from a populated struct of the type
// Manifest.ConfigPrototype returns, or a pointer to one, which is what loading a config
// file section yields.
func ConfigFromStruct(m *Manifest, v any) (*Config, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer && !rv.IsNil() {
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct || rv.Type() != m.ConfigType() {
		return nil, fmt.Errorf("%w %s: a %T is not this plugin's config type", ErrConfig, m.Kind, v)
	}
	values := make(map[string]any, rv.NumField())
	for i := 0; i < rv.NumField(); i++ {
		if fv := rv.Field(i); !fv.IsZero() { // a pointer to a zero is a zero somebody set
			if fv.Kind() == reflect.Pointer {
				fv = fv.Elem()
			}
			values[rv.Type().Field(i).Name] = fv.Interface()
		}
	}
	return NewConfig(m, values)
}

// Verify applies defaults and checks the configuration.  It is what NewConfig ends with
// and is safe to call again.
func (c *Config) Verify() error {
	m := c.manifest
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w %s: %s", ErrConfig, m.Kind, fmt.Sprintf(format, args...))
	}
	c.ApplyDefaultIngesterUUID(m.DefaultUUID)
	if err := c.BaseConfig.Verify(); err != nil {
		return fail("%v", err)
	}
	for i := range m.Config {
		v := &m.Config[i]
		val, set := c.values[v.Field()]
		if !set && v.Default != nil {
			val, set = v.Default, true
			c.values[v.Field()] = val
		}
		// an empty string or an empty list is a variable nobody filled in
		if set && isEmpty(val) {
			delete(c.values, v.Field())
			set = false
		}
		if !set {
			if v.Required {
				return fail("%s is required", v.Name)
			}
			continue
		}
		if f, ok := manifest.ToFloat(val); ok && v.Type != TypeString && v.Type != TypeSecret {
			if v.Min != nil && f < *v.Min {
				return fail("%s must be at least %v", v.Name, *v.Min)
			} else if v.Max != nil && f > *v.Max {
				return fail("%s must be at most %v", v.Name, *v.Max)
			}
		}
		if len(v.Enum) > 0 {
			var check []string
			switch x := val.(type) {
			case string:
				check = []string{x}
			case []string:
				check = x
			}
			for _, s := range check {
				if !slices.Contains(v.Enum, s) {
					return fail("%s: %q is not one of %s", v.Name, s, strings.Join(v.Enum, `, `))
				}
			}
		}
	}
	// a variable required only in the company of another, checked once every value
	// and default is in place
	for i := range m.Config {
		v := &m.Config[i]
		if v.RequiredWhen == nil {
			continue
		}
		if _, set := c.values[v.Field()]; set {
			continue
		}
		var cur any
		if other := m.Lookup(v.RequiredWhen.Field); other != nil {
			cur = c.values[other.Field()]
		}
		if conditionHolds(v.RequiredWhen, cur) {
			return fail("%s is required when %s is %q", v.Name, v.RequiredWhen.Field, fmt.Sprint(cur))
		}
	}
	if err := c.MultiTagConfig.ValidateTags(); err != nil {
		return fail("%v", err)
	}
	if c.Tag_Name != `` && len(c.tagSuffixes()) > 1 {
		return fail("Tag-Name can only be used when the streams in use are all written to one tag, use Tag-Prefix")
	}
	// last, so that the tags checked are the ones this config will really write to
	if err := hosted.VerifyTags(c); err != nil {
		return fail("%v", err)
	}
	// and the hosts it may talk to have to make sense with these values
	if _, err := c.allowedHosts(); err != nil {
		return fail("%v", err)
	}
	return nil
}

// conditionHolds reports whether a requiredWhen condition is met by the value the variable
// it names holds.  A list meets it when any one of its entries is among the condition's
// values, which is what "required when one of these datasets is selected" needs; the
// dynamic package's own Matches compares a list as one piece of text and never matches.
func conditionHolds(c *dynamic.Condition, cur any) bool {
	if list, ok := cur.([]string); ok && len(list) > 0 {
		for _, e := range list {
			if slices.Contains(c.Values, e) {
				return true
			}
		}
		return false
	}
	return c.Matches(cur)
}

func isEmpty(val any) bool {
	switch x := val.(type) {
	case string:
		return x == ``
	case []string:
		return len(x) == 0
	}
	return false
}

// Manifest returns the manifest this configuration was checked against.
func (c *Config) Manifest() *Manifest { return c.manifest }

// TagFor returns the tag a stream's entries are written to: the Tag-Name when one is set,
// otherwise the prefix followed by what the manifest gives as the stream's tag part.
func (c *Config) TagFor(stream string) string {
	return c.MultiTagConfig.ResolveTag(c.manifest.TagSuffix(stream), c.manifest.DefaultTagPrefix)
}

// tagSuffixes returns the distinct tag parts of the streams in use, in the order the
// manifest lists the streams.
func (c *Config) tagSuffixes() []string {
	var out []string
	for _, s := range c.Streams() {
		if suffix := c.manifest.TagSuffix(s); !slices.Contains(out, suffix) {
			out = append(out, suffix)
		}
	}
	return out
}

// Streams returns the streams this instance uses: every stream of the manifest, or, when
// the manifest ties them to a config variable, the ones that variable selects.
func (c *Config) Streams() []string {
	m := c.manifest
	if m.StreamsFrom != `` {
		if v := m.Lookup(m.StreamsFrom); v != nil {
			if sel, ok := c.values[v.Field()].([]string); ok && len(sel) > 0 {
				// in the manifest's order, each one once
				out := make([]string, 0, len(sel))
				for _, s := range m.Streams {
					if slices.Contains(sel, s) {
						out = append(out, s)
					}
				}
				return out
			}
		}
	}
	return m.Streams
}

// Tags implements hosted.TagProvider: every tag this instance can write to.
func (c *Config) Tags() []string {
	tags := make([]string, 0, len(c.manifest.Streams))
	for _, s := range c.Streams() {
		if t := c.TagFor(s); !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	return tags
}

// Singleton implements plugins.SingletonConfig.  Every plugin is one: a configuration of
// it runs on exactly one ingester, and that is not a manifest's to choose.
func (c *Config) Singleton() bool { return true }

// RunnerMetadata implements dynamic.MetadataProvider.
func (c *Config) RunnerMetadata() *dynamic.RunnerMetadata { return c.manifest.Metadata() }

// Equal implements hosted.Config so a reload can tell whether anything changed.  A
// different manifest is a change too, whether or not the script it pins is: the hosts a
// plugin may talk to and the limits it runs under are the manifest's to say.
func (c *Config) Equal(v any) bool {
	o, ok := v.(*Config)
	if !ok || c == nil || o == nil {
		return false
	}
	return c.BaseConfig == o.BaseConfig &&
		c.MultiTagConfig == o.MultiTagConfig &&
		c.manifest.Digest() == o.manifest.Digest() &&
		reflect.DeepEqual(c.values, o.values)
}

// SanitizedConfig implements hosted.ConfigSanitizer: the configuration with every secret
// left out, safe to report upstream.
func (c *Config) SanitizedConfig() any {
	out := make(map[string]any, len(c.values)+3)
	for i := range c.manifest.Config {
		v := &c.manifest.Config[i]
		if v.Type == TypeSecret {
			continue
		}
		if val, ok := c.values[v.Field()]; ok {
			out[v.Name] = val
		}
	}
	out[nameIngesterUUID] = c.Ingester_UUID
	if c.Tag_Name != `` {
		out[nameTagName] = c.Tag_Name
	}
	if c.Tag_Prefix != `` {
		out[nameTagPrefix] = c.Tag_Prefix
	}
	return out
}

// guestValues is the configuration as the plugin sees it in gw.config, secrets included.
func (c *Config) guestValues() map[string]any {
	return maps.Clone(c.values)
}

// streamTags maps every stream to its tag, the plugin sees it as gw.plugin.tags.
func (c *Config) streamTags() map[string]string {
	out := make(map[string]string, len(c.manifest.Streams))
	for _, s := range c.Streams() {
		out[s] = c.TagFor(s)
	}
	return out
}

// hostRule is one host a plugin may send requests to.
type hostRule struct {
	host     string // lower case, no trailing dot
	port     string // empty means the default port of the scheme
	wildcard bool   // host is a suffix, any subdomain of it matches
}

func (hr hostRule) String() string {
	s := hr.host
	if hr.wildcard {
		s = `*.` + s
	}
	if hr.port != `` {
		s += `:` + hr.port
	}
	return s
}

// allowedHosts resolves the manifest's allowedHosts against this configuration.  An entry
// that refers to a variable which is not set allows nothing and is dropped.
func (c *Config) allowedHosts() (rules []hostRule, err error) {
	for _, pat := range c.manifest.HTTP.AllowedHosts {
		if whole, ok := manifest.HostVariable(pat); ok {
			val := c.stringValue(whole)
			if val == `` {
				continue
			}
			host, port, err := hostOf(val)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", whole, err)
			}
			rules = append(rules, hostRule{host: host, port: port})
			continue
		}
		host, port, _ := strings.Cut(pat, `:`)
		rule := hostRule{port: port}
		if rest, ok := strings.CutPrefix(host, `*.`); ok {
			rule.wildcard, host = true, rest
		}
		missing := false
		var bad error
		host = manifest.ExpandPlaceholders(host, func(name string) string {
			val := c.stringValue(name)
			if val == `` {
				missing = true
			} else if !validHostFragment(val) {
				bad = fmt.Errorf("%s is used as part of a host name and may only hold letters, digits and dashes", name)
			}
			return val
		})
		if bad != nil {
			return nil, bad
		}
		if missing {
			continue
		}
		rule.host = strings.ToLower(host)
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].String() < rules[j].String() })
	return rules, nil
}

func (c *Config) stringValue(name string) string {
	if v := c.manifest.Lookup(name); v != nil {
		s, _ := c.values[v.Field()].(string)
		return s
	}
	return ``
}

// validHostFragment reports whether a configured value is safe to drop into the middle of
// a host name: one label and nothing that could turn it into a different host.
func validHostFragment(s string) bool {
	if s == `` || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

// hostOf takes a configured URL or host and returns the host and the port it names, the
// port empty when it names none.
func hostOf(val string) (host, port string, err error) {
	val = strings.TrimSpace(val)
	if !strings.Contains(val, `://`) {
		val = `https://` + val
	}
	u, err := url.Parse(val)
	if err != nil {
		return ``, ``, errors.New("not a valid URL or host")
	}
	if u.User != nil {
		return ``, ``, errors.New("a URL must not carry credentials")
	}
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), `.`)
	if host == `` {
		return ``, ``, errors.New("no host")
	}
	if ip := net.ParseIP(host); ip == nil {
		for l := range strings.SplitSeq(host, `.`) {
			if !validHostFragment(l) {
				return ``, ``, errors.New("not a valid host name")
			}
		}
	}
	return host, u.Port(), nil
}
