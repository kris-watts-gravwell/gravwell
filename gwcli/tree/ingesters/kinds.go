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
	"strings"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffoldlist"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func newKindsNav() *cobra.Command {
	const (
		use   string = "kinds"
		short string = "see what ingesters can be configured to run"
		long  string = "A kind is a type of configuration that at least one ingester has registered, such as a " +
			"plugin. It is the prototype a runner is built from: it lists every variable a runner of that kind " +
			"can set. A kind drops out of the catalog when no ingester registers it any more."
	)
	return newNav(use, short, long, []string{"kind"}, listKinds(), getKinds())
}

// kindRow is one kind as the list shows it. All of it is written by a plugin's author.
type kindRow struct {
	Kind        string
	Singleton   bool
	Version     string
	Variables   int
	Required    []string
	Description string
}

func toKindRow(k types.IngesterKind) kindRow {
	row := kindRow{
		Kind:        clean(k.Kind),
		Singleton:   k.Singleton,
		Version:     clean(k.Metadata.Version),
		Variables:   len(k.Variables),
		Required:    []string{},
		Description: clean(k.Metadata.Description),
	}
	for _, v := range k.Variables {
		if v.Required {
			row.Required = append(row.Required, clean(v.Name))
		}
	}
	return row
}

func listKinds() action.Pair {
	return scaffoldlist.NewListAction(
		"list ingester kinds",
		"Lists the kinds that ingesters have registered: the catalog of what a runner can configure.",
		kindRow{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]kindRow, error) {
			all, err := scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListIngesterKinds)
			if err != nil {
				return nil, err
			}
			rows := make([]kindRow, len(all))
			for i, k := range all {
				rows[i] = toKindRow(k)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions:     scaffold.CommonOptions{Requirements: adminOnly},
			DefaultColumns:    []string{"Kind", "Singleton", "Version", "Variables", "Required"},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no ingester has registered a kind",
		})
}

// variableRow is one variable of a kind or of a runner.
type variableRow struct {
	Kind        string
	Name        string
	Type        string
	Required    bool
	RequiredNow bool
	Enum        []string
	Value       string
	Description string
}

// shownValue renders what a variable holds, without ever rendering a secret.
func shownValue(v types.IngesterConfigVariable) string {
	if v.Type == types.IngesterVarSecret {
		if !v.Set {
			return ""
		}
		if v.Metadata[types.IngesterVarSecretEnabled] == "true" {
			if n := v.Metadata[types.IngesterVarSecretName]; n != "" {
				return "(set from stored secret " + clean(n) + ")"
			}
			return "(set from stored secret " + clean(v.Metadata[types.IngesterVarSecretID]) + ")"
		}
		return "(set)"
	}
	return clean(v.ValueString())
}

func toVariableRows(kind string, vars []types.IngesterConfigVariable) []variableRow {
	rows := make([]variableRow, len(vars))
	for i, v := range vars {
		rows[i] = variableRow{
			Kind:        clean(kind),
			Name:        clean(v.Name),
			Type:        clean(v.Type),
			Required:    v.Required,
			RequiredNow: v.RequiredNow,
			Enum:        cleanAll(v.Enum),
			Value:       shownValue(v),
			Description: clean(v.Description),
		}
	}
	return rows
}

func fetchKinds(names []string) ([]types.IngesterKind, error) {
	out := make([]types.IngesterKind, len(names))
	for i, name := range names {
		k, err := connection.Client.GetIngesterKind(name)
		if err != nil {
			return nil, errors.New(apiErr(err, name, "ingester kind"))
		}
		out[i] = k
	}
	return out, nil
}

func getKinds() action.Pair {
	return scaffoldlist.NewListAction(
		"get the variables of a kind",
		"Shows each given kind's variables: what a runner of that kind can set, their types and which are required. "+
			"Kind names are case-sensitive.",
		variableRow{},
		func(fs *pflag.FlagSet, _ scaffoldlist.DataParameters) ([]variableRow, error) {
			kinds, err := fetchKinds(fs.Args())
			if err != nil {
				return nil, err
			}
			var rows []variableRow
			for _, k := range kinds {
				rows = append(rows, toVariableRows(k.Kind, k.Variables)...)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions: scaffold.CommonOptions{
				Use:          "get",
				Example:      "get Okta",
				Requirements: adminOnly,
			},
			DefaultColumns: []string{"Kind", "Name", "Type", "Required", "Enum", "Description"},
			Pretty: func(fs *pflag.FlagSet, _ []string, _ map[string]string, _ scaffoldlist.DataParameters) (string, error) {
				kinds, err := fetchKinds(fs.Args())
				if err != nil {
					return "", err
				}
				var sb strings.Builder
				for _, k := range kinds {
					sb.WriteString(prettyKind(k))
					sb.WriteString("\n")
				}
				return strings.TrimRight(sb.String(), "\n"), nil
			},
			ValidateArgs:      getArgs("kind names"),
			QueryOptionsFlags: scaffold.QOOmit{Everything: true},
		})
}

// prettyVariables renders variables one to a paragraph. withValues adds what each holds, for a runner.
func prettyVariables(vars []types.IngesterConfigVariable, withValues bool) string {
	var sb strings.Builder
	for i, v := range vars {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString(stylesheet.Cur.PrimaryText.Bold(true).Render(clean(v.Name)))
		sb.WriteString(" " + stylesheet.Cur.TertiaryText.Render("("+clean(v.Type)+")"))
		switch {
		case v.Required:
			sb.WriteString(" required")
		case v.RequiredWhen != nil:
			sb.WriteString(fmt.Sprintf(" required when %s is %s",
				clean(v.RequiredWhen.Field), strings.Join(quoteAll(v.RequiredWhen.Values), " or ")))
		}
		if withValues {
			val := shownValue(v)
			switch {
			case val != "":
				sb.WriteString("\n  = " + val)
			case v.RequiredNow:
				sb.WriteString("\n  " + stylesheet.Cur.ErrorText.Render("not set, and required"))
			default:
				sb.WriteString("\n  " + stylesheet.Cur.TertiaryText.Render("not set"))
			}
		}
		if len(v.Enum) > 0 {
			sb.WriteString("\n  one of: " + strings.Join(cleanAll(v.Enum), ", "))
		}
		if d := clean(v.Description); d != "" {
			sb.WriteString("\n  " + d)
		}
	}
	return sb.String()
}

func quoteAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = fmt.Sprintf("%q", clean(s))
	}
	return out
}

func prettyKind(k types.IngesterKind) string {
	var docs strings.Builder
	for i, d := range k.Metadata.Documentation {
		if i > 0 {
			docs.WriteString("\n")
		}
		docs.WriteString(clean(d.Name) + ": " + clean(d.Link))
	}
	return box(k.Kind, prettyWidth,
		section{StylizedTitle: "Kind", Contents: fields(12,
			"Kind", clean(k.Kind),
			"Singleton", yesNo(k.Singleton),
			"Version", clean(k.Metadata.Version),
			"Description", clean(k.Metadata.Description),
		)},
		section{StylizedTitle: "Documentation", Contents: docs.String()},
		section{StylizedTitle: fmt.Sprintf("Variables[%d]", len(k.Variables)), Contents: prettyVariables(k.Variables, false)},
	)
}
