/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet/phrases"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold"
	"github.com/spf13/pflag"
)

// limitOnly offers --limit and nothing else: these lists have no owners and nothing is soft-deleted.
var limitOnly = scaffold.QOInclude{Limit: true}

const timeFormat = "2006-01-02 15:04:05 MST"

// clean makes text that an ingester or a plugin author wrote safe to print in a terminal.
// Classes, kinds, variable names, descriptions and load errors all come from outside Gravwell,
// so one could carry escape sequences that move the cursor, recolor or retitle the terminal,
// or bidirectional overrides that reorder what is shown.
// Line breaks and tabs become spaces, and every other control or format character is dropped.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\r', r == '\t':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// cleanAll returns the cleaned form of each string. It never returns nil, so an empty list prints as one.
func cleanAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = clean(s)
	}
	return out
}

// fmtTime renders a time for display. A zero time, which is how a null time arrives, renders as fallback.
func fmtTime(t time.Time, fallback string) string {
	if t.IsZero() {
		return fallback
	}
	return t.Local().Format(timeFormat)
}

// yesNo renders a boolean for people.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// orNone renders a list for people, with a muted marker in place of an empty one.
func orNone(l []string) string {
	if len(l) == 0 {
		return stylesheet.Cur.TertiaryText.Render("(none)")
	}
	return strings.Join(cleanAll(l), ", ")
}

// A section is one titled block of a pretty-printed item.
type section = struct {
	StylizedTitle string
	Contents      string
}

// fields builds the contents of a section from label and value pairs, one to a line.
// A pair with an empty value is left out.
func fields(width int, pairs ...string) string {
	var sb strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString(stylesheet.Cur.Field(pairs[i], width))
		sb.WriteString(pairs[i+1])
	}
	return sb.String()
}

// box draws an item as a titled box of sections. Sections with no contents are left out.
func box(title string, width int, sections ...section) string {
	all := []section{{StylizedTitle: stylesheet.Cur.TertiaryText.Bold(true).Render(" " + clean(title) + " ")}}
	for _, s := range sections {
		if s.Contents == "" {
			continue
		}
		s.StylizedTitle = " " + stylesheet.Cur.SecondaryText.Bold(true).Render(s.StylizedTitle) + " "
		all = append(all, s)
	}
	out, err := stylesheet.SegmentedBorder(
		stylesheet.Cur.ComposableSty.ComplimentaryBorder.BorderForeground(stylesheet.Cur.PrimaryText.GetForeground()),
		width, all...)
	if err != nil {
		clilog.Writer.Warnf("failed to draw %q: %v", title, err)
		return "failed to display " + clean(title)
	}
	return out
}

// ok and failed build the results of a basic action.
func ok(format string, a ...any) scaffold.Result {
	return scaffold.Result{Output: fmt.Sprintf(format, a...), Success: true}
}

func failed(format string, a ...any) scaffold.Result {
	return scaffold.Result{Output: fmt.Sprintf(format, a...)}
}

// apiErr words a failed call on one item, saying plainly when the item doesn't exist.
func apiErr(err error, id, thing string) string {
	if phrases.IsNotFoundErr(err) {
		return phrases.ErrUnknownIdentifier(id, thing).Error()
	}
	return fmt.Sprintf("%s %s: %v", thing, id, err)
}

// needArgs returns a validator that wants at least min bare arguments, or exactly one if exact.
func needArgs(what string, exact bool) func(*pflag.FlagSet) (string, error) {
	return func(fs *pflag.FlagSet) (string, error) {
		if exact && fs.NArg() != 1 {
			return phrases.Exactly1ArgRequired(what), nil
		}
		if fs.NArg() < 1 {
			return phrases.AtLeast1ArgRequired(what + "s"), nil
		}
		return "", nil
	}
}

// each runs do on every bare argument and gathers one result for each.
// A failure on one argument doesn't stop the rest.
func each(fs *pflag.FlagSet, do func(arg string) scaffold.Result) []scaffold.Result {
	results := make([]scaffold.Result, 0, fs.NArg())
	for _, arg := range fs.Args() {
		results = append(results, do(arg))
	}
	return results
}

// collect gathers a whole listing, whatever --limit is: it is for lookups, not for display.
func collect[R interface {
	GetNextCursor() string
	Items() []T
}, T any](list func(types.QueryOptions) (R, error)) ([]T, error) {
	return scaffold.CollectToLimit(types.QueryOptions{}, list)
}

// errAmbiguous is returned when a name matches more than one credential, which the API doesn't allow but a
// CLI shouldn't assume.
var errAmbiguous = errors.New("more than one credential has that name; use its ID")

// resolveCredential turns what a person typed, a credential's ID or its name, into the credential.
func resolveCredential(arg string) (types.IngesterCredential, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return types.IngesterCredential{}, errors.New("a credential ID or name is required")
	}
	if _, err := uuid.Parse(arg); err == nil {
		ic, err := connection.Client.GetIngesterCredential(arg)
		if err != nil {
			return ic, errors.New(apiErr(err, arg, "ingester credential"))
		}
		return ic, nil
	}
	all, err := collect(connection.Client.ListIngesterCredentials)
	if err != nil {
		return types.IngesterCredential{}, err
	}
	var found []types.IngesterCredential
	for _, ic := range all {
		if ic.Name == arg {
			found = append(found, ic)
		}
	}
	switch len(found) {
	case 0:
		return types.IngesterCredential{}, phrases.ErrUnknownIdentifier(arg, "ingester credential")
	case 1:
		return found[0], nil
	}
	return types.IngesterCredential{}, errAmbiguous
}

// credentialNames maps each credential's ID to its name, for display beside an ID.
// It is a convenience: on failure it returns an empty map, and IDs are shown bare.
func credentialNames() map[string]string {
	names := map[string]string{}
	all, err := collect(connection.Client.ListIngesterCredentials)
	if err != nil {
		clilog.Writer.Warnf("failed to list ingester credentials for their names: %v", err)
		return names
	}
	for _, ic := range all {
		names[ic.ID] = ic.Name
	}
	return names
}

// withName renders a credential ID with its name, if the name is known.
func withName(id string, names map[string]string) string {
	if id == "" {
		return stylesheet.Cur.TertiaryText.Render("(none)")
	}
	if n := names[id]; n != "" {
		return fmt.Sprintf("%s (%s)", clean(n), id)
	}
	return id
}

// newFile creates the file at path for writing and refuses to touch one that exists.
// It is how secrets reach disk: the file is created with perm, so a credential is never readable by
// others even for a moment, and O_EXCL means neither an existing file nor a symlink left at path is followed.
func newFile(path string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%s already exists and will not be overwritten", path)
	}
	return f, err
}

// getArgs is the ValidateArgs of the get actions.
func getArgs(what string) func(*pflag.FlagSet) (string, error) {
	return func(fs *pflag.FlagSet) (string, error) {
		if fs.NArg() < 1 {
			return phrases.AtLeast1ArgRequired(what), nil
		}
		return "", nil
	}
}
