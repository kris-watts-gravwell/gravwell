/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"context"
	"fmt"
	"iter"
	"path/filepath"
	"sync"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/delivery"
	"github.com/gravwell/gravwell/v4/hosted/plugins"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// pluginDir is where delivered plugins are kept, under the dynamic configuration storage
// directory.  The engine keeps its compiled code beside them.
const (
	pluginDir = `plugins`
	engineDir = `engine`
)

// pluginRuntime is delivered plugins as the runner sees them: the loader that decides
// which may run, and the engine that runs them.
//
// It exists only when the ingester's own configuration file asks for delivered plugins.
// Without Remote-Plugins there is no loader, the webserver is never asked for a plugin,
// and the engine is never started.
type pluginRuntime struct {
	loader *delivery.Loader
	dyn    dynamic.Manager
	lgr    *log.Logger
	dir    string
	opts   jsplugin.InstanceOptions // what this ingester's configuration allows every plugin

	// the engine is started the first time a plugin actually has something to run, not
	// when the runner starts: an ingester that is allowed delivered plugins and has been
	// offered none should not pay for one
	mtx  sync.Mutex
	host *jsplugin.Host
}

// pluginTrust reads whose plugins this ingester runs out of its configuration.
func pluginTrust(cfg dynamic.Config) (trust bundle.Trust, err error) {
	trust.AllowUnsigned = cfg.Allow_Unsigned_Plugins
	for _, s := range cfg.Plugin_Signing_Key {
		k, kerr := bundle.ParsePublicKey(s)
		if kerr != nil {
			return trust, fmt.Errorf("invalid Plugin-Signing-Key: %w", kerr)
		}
		trust.Keys = append(trust.Keys, k)
	}
	return trust, nil
}

// newPluginRuntime sets delivered plugins up and hands the loader to the dynamic
// configuration manager, which registers whatever is already cached.  Call it after the
// compiled-in kinds are registered and before the manager's Load.
func newPluginRuntime(cfg dynamic.Config, dyn dynamic.Manager, lgr *log.Logger) (*pluginRuntime, error) {
	trust, err := pluginTrust(cfg)
	if err != nil {
		return nil, err
	}
	pr := &pluginRuntime{dyn: dyn, lgr: lgr, dir: filepath.Join(cfg.Storage, pluginDir)}
	pr.opts.HTTP.AllowPrivate = cfg.Plugin_Allow_Private_Addresses
	if pr.loader, err = delivery.NewLoader(delivery.Options{
		Dir:         pr.dir,
		Trust:       trust,
		TagPrefixes: cfg.Plugin_Tag_Prefix,
		CheckSource: pr.checkSource,
		CheckConfig: pr.checkConfig,
	}); err != nil {
		return nil, err
	}
	if err = dyn.SetPluginLoader(pr.loader); err != nil {
		return nil, err
	}
	return pr, nil
}

// checkSource is the loader asking whether a plugin that was just fetched parses.
func (pr *pluginRuntime) checkSource(p *jsplugin.Plugin) error {
	host, err := pr.engine()
	if err != nil {
		return err
	}
	return host.CheckSource(context.Background(), p)
}

// checkConfig is the loader asking whether a plugin loads with a configuration.
//
// An engine that will not start is not the configuration's fault, and refusing it takes
// the configuration off the disk, so that is left to be logged by builders.
func (pr *pluginRuntime) checkConfig(ctx context.Context, p *jsplugin.Plugin, cfg *jsplugin.Config, name string) error {
	host, err := pr.engine()
	if err != nil {
		return nil
	}
	j, err := host.NewJob(ctx, p, cfg, name, pr.opts)
	if err != nil {
		return err
	}
	return j.Close()
}

// engine is the JavaScript host, started on first use.
func (pr *pluginRuntime) engine() (*jsplugin.Host, error) {
	pr.mtx.Lock()
	defer pr.mtx.Unlock()
	if pr.host != nil {
		return pr.host, nil
	}
	h, err := jsplugin.NewHost(context.Background(), jsplugin.HostOptions{CacheDir: filepath.Join(pr.dir, engineDir)})
	if err != nil {
		return nil, fmt.Errorf("failed to start the plugin engine %w", err)
	}
	pr.host = h
	return h, nil
}

// builders is one builder for each configuration of a delivered plugin's kind that the
// dynamic configuration manager found at its last Load.
//
// A configuration that cannot be built is logged and left out.  It has already been
// through the plugin's checks twice by now, when it arrived and when it was loaded, so
// what fails here is the plugin having been withdrawn in between, or the engine.
func (pr *pluginRuntime) builders() iter.Seq2[string, plugins.IngesterBuilder] {
	return func(yield func(string, plugins.IngesterBuilder) bool) {
		if pr == nil {
			return
		}
		for _, run := range pr.dyn.PluginRunners() {
			ld, ok := pr.loader.Plugin(run.Kind)
			if !ok {
				pr.lgr.Warn("no plugin is loaded for a configuration, it is not being run",
					log.KV("kind", run.Kind), log.KV("name", run.Name), log.KV("uuid", run.UUID))
				continue
			}
			cfg, err := pr.loader.Config(run.Kind, run.Config)
			if err != nil {
				pr.lgr.Error("a plugin configuration could not be built",
					log.KV("kind", run.Kind), log.KV("name", run.Name), log.KV("uuid", run.UUID), log.KVErr(err))
				continue
			}
			host, err := pr.engine()
			if err != nil {
				pr.lgr.Error("delivered plugins cannot run", log.KVErr(err))
				return
			}
			if !yield(run.Name, host.NewBuilder(ld.Plugin, cfg, run.Name, pr.opts)) {
				return
			}
		}
	}
}

// Close stops the engine if it was ever started.
func (pr *pluginRuntime) Close() error {
	if pr == nil {
		return nil
	}
	pr.mtx.Lock()
	defer pr.mtx.Unlock()
	if pr.host == nil {
		return nil
	}
	err := pr.host.Close()
	pr.host = nil
	return err
}
