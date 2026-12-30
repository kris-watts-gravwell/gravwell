/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

// familyPlugin emits one entry to each stream its configuration selects, naming the stream
// in _source, and one first that says what the plugin was told its tags are.
func familyPlugin(t *testing.T) *jsplugin.Plugin {
	t.Helper()
	return inlinePlugin(t, `
		gw.register({
			async poll() {
				gw.emit(Object.keys(gw.plugin.tags)[0], JSON.stringify(gw.plugin.tags));
				for (const s of Object.keys(gw.plugin.tags)) gw.emit(s, s, null, { _source: s });
				await gw.flush();
				if (gw.config.Verbose) gw.emit("changes", "not selected");
			},
		});`, func(m map[string]any) {
		m["streams"] = []string{"incidents", "problems", "changes", "users", "audit"}
		m["streamTags"] = map[string]string{"incidents": "itsm", "problems": "itsm", "changes": "itsm", "users": "platform"}
		m["streamsFrom"] = "Pick"
		m["config"] = append(m["config"].([]map[string]any),
			map[string]any{"name": "Pick", "type": "[]string", "enum": []string{"incidents", "problems", "changes", "users", "audit"}})
	})
}

// Streams that share a tag part are written to one tag, a stream with none of its own is
// written to a tag named after it, and an instance has the tags of the streams it selected
// and no others.
func TestStreamsShareATag(t *testing.T) {
	p := familyPlugin(t)
	all, err := jsplugin.NewConfig(p.Manifest, nil)
	if err != nil || strings.Join(all.Tags(), ",") != "test-itsm,test-platform,test-audit" {
		t.Fatalf("tags %v %v", all, err)
	}
	for stream, want := range map[string]string{"incidents": "test-itsm", "changes": "test-itsm", "users": "test-platform", "audit": "test-audit"} {
		if got := all.TagFor(stream); got != want {
			t.Errorf("stream %s goes to %s, want %s", stream, got, want)
		}
	}
	two, err := jsplugin.NewConfig(p.Manifest, map[string]any{"Pick": []string{"users", "problems", "incidents"}, "Tag-Prefix": "acme"})
	if err != nil || strings.Join(two.Tags(), ",") != "acme-itsm,acme-platform" {
		t.Fatalf("tags %v %v", two.Tags(), err)
	}

	h := jstest.NewPlugin(t, p, map[string]any{"Pick": []string{"users", "problems", "incidents"}})
	h.MustPoll()
	if tags := h.RT.Tags(); len(tags) != 2 {
		t.Fatalf("negotiated %v, want the two tags in use", tags)
	}
	itsm := h.RT.EntriesFor("test-itsm")
	if len(itsm) != 3 || itsm[1].Values["_source"] != "incidents" || itsm[2].Values["_source"] != "problems" {
		t.Fatalf("test-itsm holds %+v", itsm)
	}
	// the plugin is told the tag of each stream it may write to, and of no other
	var told map[string]string
	if err := json.Unmarshal([]byte(itsm[0].Data), &told); err != nil {
		t.Fatal(err)
	}
	if len(told) != 3 || told["incidents"] != "test-itsm" || told["problems"] != "test-itsm" || told["users"] != "test-platform" {
		t.Fatalf("the plugin was told %v", told)
	}
	if plat := h.RT.EntriesFor("test-platform"); len(plat) != 1 || plat[0].Values["_source"] != "users" {
		t.Fatalf("test-platform holds %+v", plat)
	}

	// sharing a tag does not let a plugin write a stream its configuration left out
	h = jstest.NewPlugin(t, p, map[string]any{"Pick": []string{"incidents"}, "Verbose": true})
	if _, err = h.Poll(); err == nil || !strings.Contains(err.Error(), "does not select") {
		t.Fatalf("an emit to an unselected stream of a selected tag was accepted: %v", err)
	}
}

// A Tag-Name is for an instance whose entries all go to one tag: several streams of one
// family may take it, streams of two families may not.
func TestTagNameNeedsOneTag(t *testing.T) {
	p := familyPlugin(t)
	for name, pick := range map[string][]string{
		"two families":        {"incidents", "users"},
		"a family and no map": {"problems", "audit"},
		"everything":          nil,
	} {
		vals := map[string]any{"Tag-Name": "one"}
		if pick != nil {
			vals["Pick"] = pick
		}
		if _, err := jsplugin.NewConfig(p.Manifest, vals); err == nil || !strings.Contains(err.Error(), "one tag") {
			t.Errorf("%s: Tag-Name was accepted: %v", name, err)
		}
	}
	h := jstest.NewPlugin(t, p, map[string]any{"Pick": []string{"changes", "incidents", "problems"}, "Tag-Name": "custom"})
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 4 || len(h.RT.EntriesFor("custom")) != 4 || len(h.RT.Tags()) != 1 {
		t.Fatalf("entries %+v, tags %v", ents, h.RT.Tags())
	}
	// what tag an entry is in no longer says which stream it came from, its values do
	var sources []string
	for _, e := range ents[1:] {
		sources = append(sources, e.Values["_source"].(string))
	}
	slices.Sort(sources)
	if strings.Join(sources, ",") != "changes,incidents,problems" {
		t.Fatalf("the entries came from %v", sources)
	}
}
