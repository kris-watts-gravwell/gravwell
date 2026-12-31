/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"sort"
	"strings"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// uploadPart is the multipart part an uploaded plugin arrives in.
const uploadPart = `Package`

// pluginVersionView is one stored version as the panel draws it.
type pluginVersionView struct {
	Version  string
	Digest   string
	Short    string
	Size     int
	KeyID    string
	KeyShort string
	Enabled  bool
	Running  int // ingesters that say they are running this version
}

// pluginReportView is what one ingester said about a plugin.
type pluginReportView struct {
	Ingester   string
	Credential string
	Class      string // ok, bad or unknown, the same three a runner's status is drawn in
	Text       string
}

// pluginView is one plugin as the panel draws it.
type pluginView struct {
	Kind        string
	ID          string
	Icon        template.HTML // the enabled version's, or the highest version's when disabled
	Enabled     bool
	OfferAll    bool
	Offer       string // who it is offered to, in words
	Versions    []pluginVersionView
	Credentials []credentialChoice
	Reports     []pluginReportView
}

func short(s string, n int) string { return s[:min(n, len(s))] }

// plugins draws the plugins panel.
func (u *UI) plugins(w http.ResponseWriter, r *http.Request) {
	all, err := u.store.Plugins()
	if err != nil {
		u.fail(w, err)
		return
	}
	versions, err := u.store.PluginVersions()
	if err != nil {
		u.fail(w, err)
		return
	}
	reports, err := u.store.PluginReports()
	if err != nil {
		u.fail(w, err)
		return
	}
	names := u.credentialNames()
	out := make([]pluginView, 0, len(all))
	for _, p := range all {
		pv := pluginView{Kind: p.Kind, ID: p.ID, Enabled: p.Enabled != ``, OfferAll: p.OfferAll}
		for _, v := range versions {
			if v.Kind != p.Kind {
				continue
			}
			// highest version first, so the first icon stands until the enabled one is reached
			if pv.Icon == `` || v.Digest == p.Enabled {
				pv.Icon, _ = iconFor(v.Prototype.Metadata)
			}
			running, rerr := server.RunningPluginVersion(u.store, v.Digest)
			if rerr != nil {
				u.fail(w, rerr)
				return
			}
			pv.Versions = append(pv.Versions, pluginVersionView{
				Running: len(running),
				Version: v.Version, Digest: v.Digest, Short: short(v.Digest, 12), Size: v.Size,
				KeyID: v.KeyID, KeyShort: short(v.KeyID, 12), Enabled: v.Digest == p.Enabled,
			})
		}
		var offered []string
		for _, rec := range u.creds.List() {
			sel := containsUUID(p.Credentials, rec.ID)
			if sel {
				offered = append(offered, rec.Name)
			}
			pv.Credentials = append(pv.Credentials, credentialChoice{ID: rec.ID.String(), Name: rec.Name, Revoked: rec.Revoked(), Selected: sel})
		}
		switch {
		case p.OfferAll:
			pv.Offer = `every credential`
		case len(offered) == 0:
			pv.Offer = `no credential`
		default:
			pv.Offer = strings.Join(offered, `, `)
		}
		for _, row := range reports {
			for _, st := range row.Report.Plugins {
				if st.Kind != p.Kind {
					continue
				}
				rv := pluginReportView{Ingester: row.Ingester.String(), Credential: names[row.Credential]}
				switch st.State {
				case dynamic.PluginLoaded:
					rv.Class, rv.Text = stateOK, `running v`+st.Version
					if !st.Trusted {
						rv.Text += `, accepted with no signature from a key it trusts`
					}
					if st.Digest != p.Enabled {
						rv.Class, rv.Text = stateUnknown, rv.Text+`, which is not the enabled version`
					}
				case dynamic.PluginSuperseded:
					rv.Class, rv.Text = stateUnknown, `not used, it has the kind compiled in`
					if st.CompiledVersion != `` {
						rv.Text += ` at v` + st.CompiledVersion
					}
				default:
					rv.Class, rv.Text = stateBad, `refused v`+st.Version+`: `+st.Error
				}
				pv.Reports = append(pv.Reports, rv)
			}
		}
		sort.Slice(pv.Reports, func(i, j int) bool { return pv.Reports[i].Ingester < pv.Reports[j].Ingester })
		out = append(out, pv)
	}
	u.render(w, `plugins`, struct{ Plugins []pluginView }{out})
}

// pluginLicense is the text of one stored version's license, as it was uploaded.
func (u *UI) pluginLicense(w http.ResponseWriter, r *http.Request) {
	pkg, err := u.store.PluginPackage(r.FormValue(`digest`))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	// somebody else's text: a browser is to show it and never to guess that it is a page
	w.Header().Set(`Content-Type`, `text/plain; charset=utf-8`)
	w.Header().Set(`X-Content-Type-Options`, `nosniff`)
	w.Write(pkg.License)
}

// changed draws the outcome of a change to the plugins and has the page fetch the lists
// again.  Connected ingesters are asked to poll, so the change reaches them now rather
// than at their next interval.
func (u *UI) pluginChanged(w http.ResponseWriter, format string, args ...any) {
	u.api.Refresh(nil)
	w.Header().Set(`X-Refresh`, refreshLists)
	u.render(w, `note`, note{Class: `ok`, Text: fmt.Sprintf(format, args...)})
}

// pluginUpload stores an uploaded plugin archive.
//
// The body is read up to the size a plugin may be and no further, before anything else is
// done with it.  The archive is then checked exactly as an ingester checks what it is
// sent, see Store.AddPlugin: nothing in it is run and nothing is unpacked to disk.
func (u *UI) pluginUpload(w http.ResponseWriter, r *http.Request) {
	// the archive and a little room for the multipart framing around it
	r.Body = http.MaxBytesReader(w, r.Body, bundle.MaxSize+64*1024)
	mr, err := r.MultipartReader()
	if err != nil {
		u.fail(w, fmt.Errorf("a plugin is uploaded as a multipart form with the archive in a part named %s", uploadPart))
		return
	}
	var archive []byte
	for {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			break
		} else if perr != nil {
			u.fail(w, fmt.Errorf("the upload could not be read, it may be over the %d byte limit: %w", bundle.MaxSize, perr))
			return
		}
		if part.FormName() != uploadPart {
			continue
		}
		if archive != nil {
			u.fail(w, errors.New("one plugin at a time"))
			return
		}
		if archive, err = io.ReadAll(io.LimitReader(part, bundle.MaxSize+1)); err != nil {
			u.fail(w, fmt.Errorf("the upload could not be read, it may be over the %d byte limit: %w", bundle.MaxSize, err))
			return
		}
	}
	if archive == nil {
		u.fail(w, fmt.Errorf("the upload has no part named %s", uploadPart))
		return
	}
	pv, created, err := u.store.AddPlugin(archive)
	if err != nil {
		u.fail(w, err)
		return
	}
	signed := `It is not signed, so only an ingester that allows unsigned plugins will run it.`
	if pv.Signed() {
		signed = `It is signed by key ` + pv.KeyID + `.`
	}
	if !created {
		u.pluginChanged(w, "Version %s of %s was already stored. %s", pv.Version, pv.Kind, signed)
		return
	}
	u.pluginChanged(w, "Stored version %s of %s. %s Nothing runs it until it is enabled.", pv.Version, pv.Kind, signed)
}

// pluginEnable makes one stored version the current one, or with no digest disables the
// plugin.
func (u *UI) pluginEnable(w http.ResponseWriter, r *http.Request) {
	kind, digest := r.URL.Query().Get(`kind`), r.URL.Query().Get(`digest`)
	p, err := u.store.Plugin(kind)
	if err != nil {
		u.fail(w, err)
		return
	}
	p.Enabled = digest
	if err = u.store.UpdatePlugin(p); err != nil {
		u.fail(w, err)
		return
	}
	if digest == `` {
		u.pluginChanged(w, "Disabled %s.", kind)
		return
	}
	u.pluginChanged(w, "Enabled a version of %s.", kind)
}

// pluginOffer sets which credentials a plugin is offered to.
func (u *UI) pluginOffer(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		u.fail(w, err)
		return
	}
	kind := r.URL.Query().Get(`kind`)
	p, err := u.store.Plugin(kind)
	if err != nil {
		u.fail(w, err)
		return
	}
	p.OfferAll = r.Form.Get(`all`) == `true`
	p.Credentials = nil
	for _, raw := range r.Form[`credential`] {
		id, perr := uuid.Parse(raw)
		if perr != nil {
			u.fail(w, fmt.Errorf("invalid credential %q", raw))
			return
		} else if _, gerr := u.creds.Get(id); gerr != nil {
			u.fail(w, errors.New("a credential the plugin is offered to does not exist"))
			return
		}
		if !containsUUID(p.Credentials, id) {
			p.Credentials = append(p.Credentials, id)
		}
	}
	if err = u.store.UpdatePlugin(p); err != nil {
		u.fail(w, err)
		return
	}
	u.pluginChanged(w, "Changed who %s is offered to.", kind)
}

// pluginDeleteVersion removes one stored version that is not the enabled one.  One that an
// ingester is still running is refused unless the request says to delete it anyway, see
// server.RemovePluginVersion.
func (u *UI) pluginDeleteVersion(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if err := server.RemovePluginVersion(u.store, q.Get(`digest`), q.Get(`force`) == `true`); err != nil {
		u.fail(w, err)
		return
	}
	u.pluginChanged(w, "Deleted the version.")
}

// pluginDelete removes a plugin and every version of it.  A plugin that runners depend on
// is refused unless the request says to delete those runners too, see server.RemovePlugin.
func (u *UI) pluginDelete(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get(`kind`)
	deleted, err := server.RemovePlugin(u.store, u.store, kind, r.URL.Query().Get(`runners`) == `true`)
	if err != nil {
		u.fail(w, err)
		return
	}
	if deleted > 0 {
		u.pluginChanged(w, "Deleted %s and %d runner(s) that could not run without it.", kind, deleted)
		return
	}
	u.pluginChanged(w, "Deleted %s.", kind)
}
