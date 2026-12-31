/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/bubbles/multiselectlist"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	"github.com/gravwell/gravwell/v4/gwcli/internal/listitem"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet"
	ft "github.com/gravwell/gravwell/v4/gwcli/stylesheet/flagtext"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffolddelete"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffoldlist"
	"github.com/spf13/pflag"
)

// ingesterRow is one ingester as the list shows it: what it states under every credential, gathered.
type ingesterRow struct {
	UUID        string
	Connected   bool
	LastSeen    time.Time
	Tasked      int
	Pools       []string
	Credentials []string
	Classes     []string
	Kinds       []string
}

// toIngesterRow gathers an ingester's registrations into one row.
// Classes and kinds are what the ingester said about itself, so they are cleaned for printing.
func toIngesterRow(di types.DynamicIngester) ingesterRow {
	row := ingesterRow{
		UUID:        di.UUID,
		Connected:   di.Connected,
		LastSeen:    di.LastSeen,
		Tasked:      di.Tasked,
		Pools:       cleanAll(di.Pools),
		Credentials: []string{},
		Classes:     []string{},
		Kinds:       []string{},
	}
	for _, reg := range di.Registrations {
		row.Credentials = append(row.Credentials, reg.CredentialID)
		if c := clean(reg.Class); c != "" && !slices.Contains(row.Classes, c) {
			row.Classes = append(row.Classes, c)
		}
		for _, k := range reg.Kinds {
			if k = clean(k); !slices.Contains(row.Kinds, k) {
				row.Kinds = append(row.Kinds, k)
			}
		}
	}
	slices.Sort(row.Classes)
	slices.Sort(row.Kinds)
	return row
}

func listIngesters() action.Pair {
	return scaffoldlist.NewListAction(
		"list dynamically configured ingesters",
		"Lists the ingesters that have connected for dynamic configuration, connected now or not. "+
			"Each row gathers what the ingester registered under every credential it connected with; "+
			"use `get` to see one credential at a time.",
		ingesterRow{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]ingesterRow, error) {
			all, err := scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListDynamicIngesters)
			if err != nil {
				return nil, err
			}
			rows := make([]ingesterRow, len(all))
			for i, di := range all {
				rows[i] = toIngesterRow(di)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions:     scaffold.CommonOptions{Requirements: adminOnly},
			DefaultColumns:    []string{"UUID", "Connected", "LastSeen", "Tasked", "Pools", "Classes", "Kinds"},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no ingester has connected for dynamic configuration",
		})
}

// registrationRow is one registration of one ingester: what it stated with one credential.
type registrationRow struct {
	UUID         string
	CredentialID string
	Class        string
	Kinds        []string
	Connected    bool
	LastSeen     time.Time
	Tasked       int
	Pools        []string
}

func toRegistrationRows(di types.DynamicIngester) []registrationRow {
	rows := make([]registrationRow, len(di.Registrations))
	for i, reg := range di.Registrations {
		rows[i] = registrationRow{
			UUID:         di.UUID,
			CredentialID: reg.CredentialID,
			Class:        clean(reg.Class),
			Kinds:        cleanAll(reg.Kinds),
			Connected:    reg.Connected,
			LastSeen:     reg.LastSeen,
			Tasked:       reg.Tasked,
			Pools:        cleanAll(di.Pools),
		}
	}
	return rows
}

func fetchIngesters(ids []string) ([]types.DynamicIngester, error) {
	out := make([]types.DynamicIngester, len(ids))
	for i, id := range ids {
		di, err := connection.Client.GetDynamicIngester(id)
		if err != nil {
			return nil, fmt.Errorf("%s", apiErr(err, id, "dynamic ingester"))
		}
		out[i] = di
	}
	return out, nil
}

func getIngesters() action.Pair {
	return scaffoldlist.NewListAction(
		"get ingester details",
		"Shows what each given ingester registered, one credential at a time: its class, the kinds it offers, "+
			"whether it is connected and how many runners it is meant to run.",
		registrationRow{},
		func(fs *pflag.FlagSet, _ scaffoldlist.DataParameters) ([]registrationRow, error) {
			ings, err := fetchIngesters(fs.Args())
			if err != nil {
				return nil, err
			}
			var rows []registrationRow
			for _, di := range ings {
				rows = append(rows, toRegistrationRows(di)...)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions: scaffold.CommonOptions{
				Use:          "get",
				Example:      "get UUID1 UUID2",
				Requirements: adminOnly,
			},
			Pretty: func(fs *pflag.FlagSet, _ []string, _ map[string]string, _ scaffoldlist.DataParameters) (string, error) {
				ings, err := fetchIngesters(fs.Args())
				if err != nil {
					return "", err
				}
				names := credentialNames()
				var sb strings.Builder
				for _, di := range ings {
					sb.WriteString(prettyIngester(di, names))
					sb.WriteString("\n")
				}
				return strings.TrimRight(sb.String(), "\n"), nil
			},
			ValidateArgs:      getArgs("ingester UUIDs"),
			QueryOptionsFlags: scaffold.QOOmit{Everything: true},
		})
}

const prettyWidth = 78

// prettyPluginReport sums up what an ingester says about delivered plugins. `plugins get` has the detail.
func prettyPluginReport(r *types.IngesterPluginReport) string {
	if r == nil {
		return stylesheet.Cur.TertiaryText.Render("(doesn't take delivered plugins)")
	}
	out := make([]string, len(r.Plugins))
	for i, st := range r.Plugins {
		out[i] = st.Kind + " " + st.Version + " " + st.State
	}
	return orNone(out)
}

func prettyIngester(di types.DynamicIngester, names map[string]string) string {
	const w = 12
	secs := []section{{
		StylizedTitle: "Ingester",
		Contents: fields(w,
			"UUID", di.UUID,
			"Connected", yesNo(di.Connected),
			"Last seen", fmtTime(di.LastSeen, "never"),
			"Tasked", fmt.Sprintf("%d runner(s)", di.Tasked),
			"Pools", orNone(di.Pools),
		),
	}}
	for _, reg := range di.Registrations {
		class := clean(reg.Class)
		if class == "" {
			class = stylesheet.Cur.TertiaryText.Render("(none)")
		}
		secs = append(secs, section{
			StylizedTitle: "Registration",
			Contents: fields(w,
				"Credential", withName(reg.CredentialID, names),
				"Class", class,
				"Kinds", orNone(reg.Kinds),
				"Plugins", prettyPluginReport(reg.PluginReport),
				"Connected", yesNo(reg.Connected),
				"Last seen", fmtTime(reg.LastSeen, "never"),
				"Tasked", fmt.Sprintf("%d runner(s)", reg.Tasked),
			),
		})
	}
	return box(di.UUID, prettyWidth, secs...)
}

func forgetIngesters() action.Pair {
	return scaffold.NewBasicAction("forget",
		"forget ingesters that aren't connected",
		"Removes what each given ingester registered, under every credential: its kinds and the statuses it reported. "+
			"The ingester is then no longer listed. Its pools are kept, no runner is deleted, and it registers again "+
			"the next time it connects. To keep an ingester out, revoke its credential.\n"+
			"An ingester that is connected can't be forgotten.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			return each(fs, func(id string) scaffold.Result {
				if err := connection.Client.ForgetDynamicIngester(id); err != nil {
					return failed("%s", apiErr(err, id, "dynamic ingester"))
				}
				return ok("forgot ingester %s", id)
			}), nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage:        "forget " + ft.VariadicArgs("UUID", true),
				Example:      "forget 5f1d9e4c-2b1a-4c1e-9d3e-7a2b8c9d0e1f",
				Requirements: adminOnly,
			},
			ValidateArgs: needArgs("ingester UUID", false),
		})
}

func deleteIngesters() action.Pair {
	return scaffolddelete.NewDeleteAction("ingester",
		func(dryrun bool, id string, _ *pflag.FlagSet) error {
			if dryrun {
				_, err := connection.Client.GetDynamicIngester(id)
				return err
			}
			return connection.Client.DeleteDynamicIngester(id)
		},
		func(scaffolddelete.DataParameters) ([]multiselectlist.SelectableItem[string], error) {
			all, err := collect(connection.Client.ListDynamicIngesters)
			if err != nil {
				return nil, err
			}
			items := make([]multiselectlist.SelectableItem[string], len(all))
			for i, di := range all {
				row := toIngesterRow(di)
				state := "not connected"
				if di.Connected {
					state = "connected, so it can't be deleted"
				}
				items[i] = &listitem.Generic{
					ID_:        di.UUID,
					Name:       di.UUID,
					SecondLine: fmt.Sprintf("%s; kinds: %s", state, strings.Join(row.Kinds, ", ")),
				}
			}
			return items, nil
		},
		scaffolddelete.Options{
			CommonOptions: scaffold.CommonOptions{
				Long: "Delete one or more ingesters that aren't connected, by UUID or selection. " +
					"Deleting does what forgetting does and also removes the ingester's pools. " +
					"It never deletes a runner, and it isn't a ban: an ingester that connects again with a valid " +
					"credential appears again, in no pools.",
				Requirements: adminOnly,
			},
		})
}

func listClasses() action.Pair {
	return scaffoldlist.NewListAction(
		"list ingester classes",
		"Lists the classes that known ingesters declared when they connected. A runner can be limited to classes.",
		types.IngesterClass{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]types.IngesterClass, error) {
			all, err := scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListIngesterClasses)
			for i := range all {
				all[i].Name = clean(all[i].Name)
			}
			return all, err
		},
		nil,
		scaffoldlist.Options{
			CommonOptions:     scaffold.CommonOptions{Use: "classes", Requirements: adminOnly},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no ingester has declared a class",
		})
}
