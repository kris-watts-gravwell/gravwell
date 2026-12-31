/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Command gwjs is the plugin author's tool for JavaScript hosted ingester plugins.  It
// checks a plugin, pins its source in its manifest, and runs it outside of a runner,
// printing what it would have ingested.
//
//	gwjs pin   <dir>                      write the digests of its files into manifest.json
//	gwjs check <dir>                      load the plugin and describe it
//	gwjs run   <dir> -config values.json  poll the plugin and print its entries
//	gwjs types                            print gravwell.d.ts
//	gwjs keygen -out <name>               make a key to sign plugins with
//	gwjs sign   <dir> -key <name>.key     sign the plugin, writing manifest.sig
//	gwjs pack   <dir> [-o file]           write the plugin as one .gwplugin archive
//	gwjs verify <file> [-key <pub>]...    check an archive and its signature
//
// A plugin directory holds manifest.json, plugin.js, LICENSE and icon.svg, and
// manifest.sig once signed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/crewjam/rfc5424"
	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/quickjs"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/sdk"
	"github.com/gravwell/gravwell/v4/hosted/storage"
	"github.com/gravwell/gravwell/v4/ingest/entry"
)

const (
	manifestFile = bundle.ManifestName
	sourceFile   = bundle.SourceName
	licenseFile  = bundle.LicenseName
	iconFile     = bundle.IconName
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "gwjs:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gwjs pin|check|run|types|keygen|sign|pack|verify [args]")
	}
	switch args[0] {
	case `pin`:
		if len(args) != 2 {
			return errors.New("usage: gwjs pin <dir>")
		}
		return pin(args[1], stdout)
	case `check`:
		if len(args) != 2 {
			return errors.New("usage: gwjs check <dir>")
		}
		return check(args[1], stdout)
	case `run`:
		return runPlugin(args[1:], stdout, stderr)
	case `types`:
		_, err := io.WriteString(stdout, sdk.Declarations)
		return err
	case `keygen`:
		return keygen(args[1:], stdout)
	case `sign`:
		return sign(args[1:], stdout)
	case `pack`:
		return pack(args[1:], stdout)
	case `verify`:
		return verify(args[1:], stdout)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// pin writes the digests of the plugin's files into the manifest.  The manifest is edited
// as text so that its formatting and member order are left alone.
func pin(dir string, stdout io.Writer) error {
	pkg, err := bundle.ReadDir(dir)
	if err != nil {
		return err
	}
	pkg.Signature = nil // one made before now is for another manifest
	mpath := filepath.Join(dir, manifestFile)
	out := pkg.Manifest
	pins := []struct {
		member, file string
		body         []byte
	}{{`sha256`, sourceFile, pkg.Source}, {`licenseSHA256`, licenseFile, pkg.License}, {`iconSHA256`, iconFile, pkg.Icon}}
	for _, p := range pins {
		rx := regexp.MustCompile(`("` + p.member + `"\s*:\s*")[^"]*(")`)
		if n := len(rx.FindAll(out, -1)); n != 1 {
			return fmt.Errorf("%s must have exactly one %q member to update, found %d", mpath, p.member, n)
		}
		out = rx.ReplaceAll(out, []byte(`${1}`+jsplugin.Digest(p.body)+`${2}`))
	}
	before := pkg.Manifest
	pkg.Manifest = out
	if _, err = pkg.Check(); err != nil {
		return fmt.Errorf("the plugin is not valid: %w", err)
	}
	if !bytes.Equal(out, before) {
		if err = os.WriteFile(mpath, out, 0o644); err != nil {
			return err
		}
	}
	for _, p := range pins {
		fmt.Fprintf(stdout, "%s  %s\n", jsplugin.Digest(p.body), filepath.Join(dir, p.file))
	}
	return nil
}

func load(dir string) (*jsplugin.Plugin, error) {
	mf, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return nil, err
	}
	src, err := os.ReadFile(filepath.Join(dir, sourceFile))
	if err != nil {
		return nil, err
	}
	return jsplugin.Load(mf, src)
}

// check loads a plugin the way a runner would, short of giving it a configuration, and
// prints what the manifest declares.
func check(dir string, stdout io.Writer) error {
	pkg, err := bundle.ReadDir(dir)
	if err != nil {
		return err
	}
	m, err := pkg.Check()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "kind        %s\nid          %s\nversion     %s\nsource      %d bytes, sha256 %s\n", m.Kind, m.ID, m.Version, len(pkg.Source), m.SHA256)
	title, _, _ := strings.Cut(strings.TrimSpace(string(pkg.License)), "\n")
	fmt.Fprintf(stdout, "license     %d bytes, %q\nicon        %d bytes\n", len(pkg.License), strings.TrimSpace(title), len(pkg.Icon))
	fmt.Fprintf(stdout, "streams     %s (tag prefix %q)\n", strings.Join(m.Streams, ", "), m.DefaultTagPrefix)
	if len(m.StreamTags) > 0 {
		var tags []string
		for _, s := range m.Streams {
			if tag := m.DefaultTagPrefix + "-" + m.TagSuffix(s); !slices.Contains(tags, tag) {
				tags = append(tags, tag)
			}
		}
		fmt.Fprintf(stdout, "tags        %s\n", strings.Join(tags, ", "))
	}
	fmt.Fprintf(stdout, "hosts       %s\n", strings.Join(m.HTTP.AllowedHosts, ", "))
	fmt.Fprintln(stdout, "config")
	for _, v := range m.Config {
		var notes []string
		if v.Required {
			notes = append(notes, "required")
		}
		if v.Default != nil {
			notes = append(notes, fmt.Sprintf("default %v", v.Default))
		}
		if len(v.Enum) > 0 {
			notes = append(notes, "one of "+strings.Join(v.Enum, "|"))
		}
		fmt.Fprintf(stdout, "  %-24s %-9s %s\n", v.Name, v.Type, strings.Join(notes, ", "))
	}
	// evaluating the script needs a configuration, and one that satisfies the manifest
	// cannot be made up here: syntax is checked by compiling it as a function body that
	// is never called
	eng, err := quickjs.NewEngine(context.Background(), quickjs.EngineConfig{})
	if err != nil {
		return err
	}
	defer eng.Close(context.Background())
	inst, err := eng.NewInstance(context.Background(), quickjs.InstanceConfig{})
	if err != nil {
		return err
	}
	defer inst.Close(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	quoted, _ := json.Marshal(string(pkg.Source))
	if err = inst.Eval(ctx, m.Kind+`.js`, `new Function(`+string(quoted)+`)`); err != nil {
		return fmt.Errorf("the script does not parse: %w", err)
	}
	fmt.Fprintln(stdout, "ok")
	return nil
}

// runPlugin polls a plugin with a real HTTP client and an in-memory runtime, printing
// each entry as a line of JSON on stdout and the plugin's log on stderr.
func runPlugin(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("gwjs run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "JSON file of configuration values, by variable name")
	statePath := fs.String("state", "", "JSON file state is read from at start and written to at exit")
	polls := fs.Int("polls", 1, "stop after this many polls, 0 to keep going until interrupted")
	follow := fs.Bool("wait", false, "wait out the delay each poll asks for instead of polling again at once")
	allowPrivate := fs.Bool("allow-private", false, "let the plugin connect to loopback and private addresses")
	allowHTTP := fs.Bool("allow-http", false, "let the plugin use plain http")
	if len(args) == 0 {
		return errors.New("usage: gwjs run <dir> [flags]")
	}
	dir := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	p, err := load(dir)
	if err != nil {
		return err
	}
	values := map[string]any{}
	if *cfgPath != `` {
		if err = readJSON(*cfgPath, &values); err != nil {
			return err
		}
	}
	cfg, err := jsplugin.NewConfig(p.Manifest, values)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	host, err := jsplugin.NewHost(ctx, jsplugin.HostOptions{})
	if err != nil {
		return err
	}
	defer host.Close()
	job, err := host.NewJob(ctx, p, cfg, "gwjs", jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{
		AllowPrivate: *allowPrivate, AllowInsecureHTTP: *allowHTTP,
	}})
	if err != nil {
		return err
	}
	defer job.Close()
	rt := &cliRuntime{ctx: ctx, stdout: stdout, stderr: stderr, store: map[string]string{}, names: map[entry.EntryTag]string{}}
	if *statePath != `` {
		if err = readJSON(*statePath, &rt.store); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		defer func() {
			if b, merr := json.MarshalIndent(rt.store, "", "  "); merr == nil {
				os.WriteFile(*statePath, append(b, '\n'), 0o600)
			}
		}()
	}
	for n := 1; ctx.Err() == nil; n++ {
		cont, err := job.Handle(ctx, rt)
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr, "poll %d: %d entries so far, next %s\n", n, rt.count, cont)
		if cont == nil || (*polls > 0 && n >= *polls) {
			break
		}
		if *follow && rt.Sleep(cont.Delay) {
			break
		}
	}
	return nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// cliRuntime is a hosted.Runtime that prints instead of ingesting.
type cliRuntime struct {
	hosted.StatusTracker
	ctx    context.Context
	mu     sync.Mutex
	stdout io.Writer
	stderr io.Writer
	store  map[string]string
	names  map[entry.EntryTag]string
	count  int
}

var _ hosted.Runtime = (*cliRuntime)(nil)

func (r *cliRuntime) Alive() bool              { return true }
func (r *cliRuntime) Context() context.Context { return r.ctx }

func (r *cliRuntime) Sleep(d time.Duration) bool {
	tmr := time.NewTimer(d)
	defer tmr.Stop()
	select {
	case <-tmr.C:
		return false
	case <-r.ctx.Done():
		return true
	}
}

func (r *cliRuntime) log(level, msg string, sds []rfc5424.SDParam) {
	parts := make([]string, 0, len(sds))
	for _, sd := range sds {
		parts = append(parts, fmt.Sprintf("%s=%q", sd.Name, sd.Value))
	}
	sort.Strings(parts)
	r.mu.Lock()
	fmt.Fprintf(r.stderr, "%-5s %s %s\n", level, msg, strings.Join(parts, " "))
	r.mu.Unlock()
}

func (r *cliRuntime) Debug(msg string, sds ...rfc5424.SDParam)    { r.log("debug", msg, sds) }
func (r *cliRuntime) Info(msg string, sds ...rfc5424.SDParam)     { r.log("info", msg, sds) }
func (r *cliRuntime) Warn(msg string, sds ...rfc5424.SDParam)     { r.log("warn", msg, sds) }
func (r *cliRuntime) Error(msg string, sds ...rfc5424.SDParam)    { r.log("error", msg, sds) }
func (r *cliRuntime) Critical(msg string, sds ...rfc5424.SDParam) { r.log("crit", msg, sds) }

func (r *cliRuntime) NegotiateTag(name string) (entry.EntryTag, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for t, n := range r.names {
		if n == name {
			return t, nil
		}
	}
	t := entry.EntryTag(len(r.names) + 1)
	r.names[t] = name
	return t, nil
}

func (r *cliRuntime) Write(e entry.Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := struct {
		Tag  string          `json:"tag"`
		TS   time.Time       `json:"ts"`
		JSON json.RawMessage `json:"json,omitempty"`
		Data string          `json:"data,omitempty"`
		// the enumerated values, each the way the ingest library prints it
		Values map[string]string `json:"values,omitempty"`
	}{Tag: r.names[e.Tag], TS: e.TS.StandardTime().UTC()}
	if evs := e.EnumeratedValues(); len(evs) > 0 {
		line.Values = make(map[string]string, len(evs))
		for _, ev := range evs {
			line.Values[ev.Name] = ev.Value.String()
		}
	}
	// an entry that is itself JSON is shown as JSON, anything else as a string
	if json.Valid(e.Data) {
		line.JSON = e.Data
	} else {
		line.Data = string(e.Data)
	}
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	r.count++
	_, err = fmt.Fprintf(r.stdout, "%s\n", b)
	return err
}

func (r *cliRuntime) Get(key string) ([]byte, error) {
	s, err := r.GetString(key)
	return []byte(s), err
}
func (r *cliRuntime) Put(key string, v []byte) error { return r.PutString(key, string(v)) }

func (r *cliRuntime) GetString(key string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.store[key]
	if !ok {
		return ``, storage.ErrStorageNotFound
	}
	return v, nil
}

func (r *cliRuntime) PutString(key, v string) error {
	r.mu.Lock()
	r.store[key] = v
	r.mu.Unlock()
	return nil
}

func (r *cliRuntime) GetInt64(key string) (v int64, err error) {
	s, err := r.GetString(key)
	if err == nil {
		_, err = fmt.Sscanf(s, "%d", &v)
	}
	return
}
func (r *cliRuntime) PutInt64(key string, v int64) error { return r.PutString(key, fmt.Sprint(v)) }

func (r *cliRuntime) GetTime(key string) (time.Time, error) {
	s, err := r.GetString(key)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, s)
}
func (r *cliRuntime) PutTime(key string, v time.Time) error {
	return r.PutString(key, v.Format(time.RFC3339Nano))
}
