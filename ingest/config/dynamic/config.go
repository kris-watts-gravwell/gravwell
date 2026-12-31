/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package dynamic lets an ingester take runner configurations from a Gravwell webserver
// at runtime rather than only from its config file.  A Manager syncs definitions from the
// webserver, validates and stores them locally, and starts or stops runners to match.
package dynamic

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
)

const (
	// defaultWebserverScheme is attached to webserver endpoints that do not specify a protocol.
	defaultWebserverScheme = `http`

	// storageMode is the permission set applied when we have to create the storage directory.
	storageMode = 0770

	// confExt is the extension the overlay loader consumes.  It is spelled out here
	// rather than borrowed from ingest/config, which keeps its own copy unexported, and a
	// disagreement between the two would mean writing files that nothing ever reads.
	confExt = `.conf`

	// envIngestControlCredential may hold the credential itself, the PEM text an operator
	// downloaded, for an ingester that has nowhere to keep a file.  A container is the
	// usual case.  Credential-File wins when both are set.
	envIngestControlCredential = `GRAVWELL_INGEST_CONTROL_CREDENTIAL`
)

// Config type manages the static config for dynamic ingesters which specifies
// the storage location, webserver addresses, credential, and other
// configuration parameters needed to perform dynamic configuration
type Config struct {
	Webserver []string //REQUIRED list of webservers to communicate with

	//REQUIRED unless the credential is supplied in the environment: the path of the
	//credential file an operator generated on the webserver and downloaded.  It holds this
	//ingester's key, its certificate, and the certificate of the authority the webserver
	//is checked against.  The path is reported with the rest of the configuration, the
	//contents never are: the credential is held in a member that is not marshalled.
	Credential_File string

	// cred is the credential Verify loaded, from Credential_File or the environment.
	cred *identity.Credential

	Storage string //REQUIRED storage location for configs
	Class   string //OPTIONAL free form string to categorize an ingester for pulling configs

	//OPTIONAL how often to ask the webserver for configuration, as a duration string
	//e.g. "30s" or "5m".  Empty takes the default.  A webserver that pushes a change
	//reaches us sooner, this is the floor rather than the only path.
	Poll_Interval string

	//OPTIONAL skip verification of the webserver's TLS certificate on https:// and wss://
	//endpoints, for a webserver with a self signed certificate or one from a CA this host
	//does not trust.  This gives up less than it used to: the control handshake checks the
	//webserver against the authority certificate in the credential file and encrypts every
	//frame itself, whatever TLS does.  What is lost is TLS as a second layer, and the HTTP
	//upgrade request is exposed to anyone in the path.  Prefer installing the CA.
	Insecure_Skip_TLS_Verify bool

	// Remote_Plugins lets this ingester run plugins a webserver delivers.  It is off
	// unless this file says otherwise: an install that never asked for delivered code
	// never runs any, whatever a webserver offers it.
	Remote_Plugins bool
	// Plugin_Signing_Key lists the public keys a delivered plugin may be signed with,
	// each as "ed25519:" and the base64 of the key.  A plugin that no listed key signed
	// is refused.  The list lives here and nowhere else: nothing a webserver sends adds a
	// key to it.
	Plugin_Signing_Key []string
	// Allow_Unsigned_Plugins runs delivered plugins that no listed key vouches for.  It
	// makes whoever can upload to the webserver the one who is trusted.
	Allow_Unsigned_Plugins bool
	// Plugin_Tag_Prefix restricts the tags a delivered plugin may write to tags that
	// start with one of these.  Empty leaves a plugin to the tags its configuration names.
	Plugin_Tag_Prefix []string
	// Plugin_Allow_Private_Addresses lets delivered plugins connect to loopback, private
	// and other addresses that are not on the public internet.  It is for collecting from
	// something inside the network, and off unless this file says otherwise: with it on,
	// whoever can configure a delivered plugin can have it talk to what this host can
	// reach, within the hosts its manifest allows.
	Plugin_Allow_Private_Addresses bool
}

// tlsConfig is what the dialer uses on an https:// endpoint.  nil takes the defaults,
// which verify the certificate against the system roots.
func (c Config) tlsConfig() *tls.Config {
	if !c.Insecure_Skip_TLS_Verify {
		return nil
	}
	return &tls.Config{InsecureSkipVerify: true}
}

// DefaultPollInterval is how often a connected ingester asks for its configuration when
// Poll_Interval is not set.
const DefaultPollInterval = 30 * time.Second

// MinPollInterval is the floor.  Polling faster than this is a mistake that turns a fleet
// of ingesters into load on the webserver, so it is clamped rather than honored.
const MinPollInterval = time.Second

// PollInterval is the configured interval, or the default.  Verify has already checked
// that it parses, so an unparseable value here can only mean Verify was not called and
// the default is the safe answer.
func (c Config) PollInterval() time.Duration {
	if c.Poll_Interval == `` {
		return DefaultPollInterval
	}
	d, err := time.ParseDuration(c.Poll_Interval)
	if err != nil || d < MinPollInterval {
		return DefaultPollInterval
	}
	return d
}

func (c *Config) Verify() (err error) {
	if c == nil {
		return errors.New("nil config")
	}
	if !c.Enabled() {
		return
	}

	if len(c.Webserver) == 0 {
		return errors.New("missing webserver endpoints")
	} else if len(c.Storage) == 0 {
		return errors.New("missing Storage")
	}
	// a class that cannot be stated in the handshake is a mistake to report now, not an
	// authentication failure to puzzle over later
	if err = rpc.ValidClass(c.Class); err != nil {
		return fmt.Errorf("invalid Class %q %w", c.Class, err)
	}
	// The credential is loaded after Enabled on purpose: an environment variable on its
	// own must not switch dynamic configuration on for an ingester whose config never
	// asked for it.
	if err = c.loadCredential(); err != nil {
		return
	}

	// iterate over the the Webserver endpoints and parse them as URLS
	// if a URL does not have protocol attach http://
	for i, ws := range c.Webserver {
		orig := strings.TrimSpace(ws)
		if orig == `` {
			return fmt.Errorf("webserver endpoint %d is empty", i)
		}
		ws = orig
		if !strings.Contains(ws, `://`) {
			ws = defaultWebserverScheme + `://` + ws
		}
		var uri *url.URL
		if uri, err = url.Parse(ws); err != nil {
			return fmt.Errorf("invalid webserver endpoint %q %w", orig, err)
		} else if uri.Host == `` {
			return fmt.Errorf("invalid webserver endpoint %q missing host", orig)
		}
		switch uri.Scheme {
		case `http`, `https`:
		case `ws`, `wss`:
			// the connection is a websocket, so an operator following the advice to use
			// wss:// writes exactly that.  The dialer is handed the http form and derives
			// the websocket one itself.
			uri.Scheme = map[string]string{`ws`: `http`, `wss`: `https`}[uri.Scheme]
		case ``:
			uri.Scheme = `http` // set http if no scheme
		default:
			return fmt.Errorf("invalid webserver endpoint %q unsupported scheme %q", orig, uri.Scheme)
		}
		c.Webserver[i] = uri.String()
	}

	// the poll interval is optional, but if it is set it has to make sense
	// a plugin has to be vouched for by somebody.  With delivered plugins on, no key
	// listed and unsigned ones not allowed, every plugin would be refused, and the
	// operator would find that out one refusal at a time.
	if c.Remote_Plugins && len(c.Plugin_Signing_Key) == 0 && !c.Allow_Unsigned_Plugins {
		return errors.New("Remote-Plugins is set with no Plugin-Signing-Key: list the keys plugins are signed with, or set Allow-Unsigned-Plugins")
	}
	for _, p := range c.Plugin_Tag_Prefix {
		if strings.TrimSpace(p) == `` {
			return errors.New("an empty Plugin-Tag-Prefix would allow every tag, leave the setting out instead")
		}
	}

	if c.Poll_Interval != `` {
		d, perr := time.ParseDuration(c.Poll_Interval)
		if perr != nil {
			return fmt.Errorf("invalid Poll-Interval %q %w", c.Poll_Interval, perr)
		} else if d < MinPollInterval {
			return fmt.Errorf("invalid Poll-Interval %v, the minimum is %v", d, MinPollInterval)
		}
	}

	// check that storage points to a writable directory
	// if we get a not exist error, make it with user/group RWX permissions
	if fi, lerr := os.Stat(c.Storage); lerr != nil {
		if !os.IsNotExist(lerr) {
			return fmt.Errorf("failed to stat Storage %q %w", c.Storage, lerr)
		} else if err = os.MkdirAll(c.Storage, storageMode); err != nil {
			return fmt.Errorf("failed to create Storage %q %w", c.Storage, err)
		}
	} else if !fi.IsDir() {
		return fmt.Errorf("Storage %q is not a directory", c.Storage)
	}

	// permission bits alone are not enough to know that we can write, so actually try it
	if err = checkWritableDir(c.Storage); err != nil {
		return fmt.Errorf("Storage %q is not writable %w", c.Storage, err)
	}

	return
}

// Enabled reports whether anything in this block was set.
//
// Every member counts, Poll_Interval included.  A member left out of this check is one
// somebody can set on its own and have silently ignored: the block reads as disabled,
// Verify returns without looking at it, and the ingester starts with no dynamic
// configuration and no complaint about the half filled in section meant to turn it on.
func (c Config) Enabled() bool {
	if len(c.Webserver) == 0 && c.Credential_File == `` && c.Storage == `` &&
		c.Class == `` && c.Poll_Interval == `` && !c.Insecure_Skip_TLS_Verify &&
		!c.Remote_Plugins && len(c.Plugin_Signing_Key) == 0 && !c.Allow_Unsigned_Plugins && len(c.Plugin_Tag_Prefix) == 0 &&
		!c.Plugin_Allow_Private_Addresses {
		return false
	}
	return true // SOMETHING was enabled, so run validate
}

// loadCredential reads and checks the credential.  A file named in the configuration
// wins; the environment only supplies one when no file is named, the same precedence
// every other secret here uses.  It is read once, here, so a credential that is missing or
// damaged is reported at startup rather than at the first connection.
func (c *Config) loadCredential() (err error) {
	var data []byte
	var from string
	if c.Credential_File != `` {
		from = `Credential-File ` + c.Credential_File
		if data, err = os.ReadFile(c.Credential_File); err != nil {
			return fmt.Errorf("failed to read %s %w", from, err)
		}
	} else if v, ok := os.LookupEnv(envIngestControlCredential); ok && strings.TrimSpace(v) != `` {
		from = envIngestControlCredential
		data = []byte(v)
	} else {
		return fmt.Errorf("missing Credential-File, and %s is not set", envIngestControlCredential)
	}
	if c.cred, err = identity.Parse(data); err != nil {
		return fmt.Errorf("the credential in %s is not usable %w", from, err)
	}
	if _, err = identity.CredentialID(c.cred.Certificate); err != nil {
		c.cred = nil
		return fmt.Errorf("the credential in %s is not usable %w", from, err)
	}
	return nil
}

// Credential is the credential Verify loaded, nil before Verify has run.
func (c Config) Credential() *identity.Credential { return c.cred }

// checkWritableDir ensures that we can create files in the given directory by
// creating a temporary file and then cleaning it up.
func checkWritableDir(dir string) (err error) {
	var fout *os.File
	if fout, err = os.CreateTemp(dir, `.gravwell`); err != nil {
		return
	}
	name := fout.Name()
	if err = fout.Close(); err != nil {
		os.Remove(name)
		return
	}
	return os.Remove(name)
}
