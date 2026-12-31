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
	"strings"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet"
	ft "github.com/gravwell/gravwell/v4/gwcli/stylesheet/flagtext"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet/phrases"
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
			"can set.\n" +
			"A kind belongs to the credential its ingesters registered it with. A kind that ingesters on two " +
			"credentials have registered is listed once for each, and a runner is built from the one registered " +
			"with the runner's own credential. A kind drops out of a credential's catalog when no ingester on that " +
			"credential registers it any more."
	)
	return newNav(use, short, long, []string{"kind"}, listKinds(), getKinds())
}

// kindRow is one kind, as registered with one credential, as the list shows it.
// All of it but the credential is written by a plugin's author.
type kindRow struct {
	Kind         string
	Credential   string
	CredentialID string
	Singleton    bool
	Source       string
	Version      string
	Variables    int
	Required     []string
	Description  string
}

// kindSource says whether a kind is described by a delivered plugin or by one compiled into the ingester.
func kindSource(k types.IngesterKind) string {
	if k.Plugin != nil {
		return "delivered"
	}
	return "compiled-in"
}

func toKindRow(k types.IngesterKind, names map[string]string) kindRow {
	row := kindRow{
		Kind:         clean(k.Kind),
		Credential:   clean(names[k.CredentialID]),
		CredentialID: clean(k.CredentialID),
		Singleton:    k.Singleton,
		Source:       kindSource(k),
		Version:      clean(k.Metadata.Version),
		Variables:    len(k.Variables),
		Required:     []string{},
		Description:  clean(k.Metadata.Description),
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
		"Lists the kinds that ingesters have registered: the catalog of what a runner can configure. "+
			"A kind is listed once for each credential its ingesters registered it with. "+
			"--"+flagCredential+" lists one credential's kinds, which are the kinds a runner bound to it can be.",
		kindRow{},
		func(fs *pflag.FlagSet, params scaffoldlist.DataParameters) ([]kindRow, error) {
			opts := params.QueryOptions
			if fs.Changed(flagCredential) {
				arg, err := fs.GetString(flagCredential)
				clilog.GetFlag(err)
				cred, err := resolveCredential(arg)
				if err != nil {
					return nil, err
				}
				opts.Filters = append(opts.Filters, types.Filter{Key: "CredentialID", Operation: "=", Values: []any{cred.ID}})
			}
			all, err := scaffold.CollectToLimit(opts, connection.Client.ListIngesterCredentialKinds)
			if err != nil {
				return nil, err
			}
			names := credentialNames()
			rows := make([]kindRow, len(all))
			for i, k := range all {
				rows[i] = toKindRow(k, names)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions: scaffold.CommonOptions{
				Example: "list --credential edge-hosts",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.String(flagCredential, "", "list only the kinds registered with this credential, by ID or name")
					return fs
				},
				Requirements: adminOnly,
			},
			DefaultColumns:    []string{"Kind", "Credential", "Singleton", "Source", "Version", "Variables", "Required"},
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

// kindErr words a failed read of a kind under a credential. A kind that is not found there may well be
// registered with another credential, so the message says where it was looked for and how to see what is there.
func kindErr(err error, kind string, cred types.IngesterCredential) error {
	if phrases.IsNotFoundErr(err) {
		return fmt.Errorf("%q is not a known ingester kind for credential %s: no ingester has registered it with that credential. "+
			"`kinds list --%s` shows what one has", clean(kind), clean(cred.Name), flagCredential)
	}
	return fmt.Errorf("ingester kind %s: %v", clean(kind), err)
}

// fetchKinds reads each named kind as the ingesters on one credential registered it.
func fetchKinds(fs *pflag.FlagSet) ([]types.IngesterKind, types.IngesterCredential, error) {
	arg, err := fs.GetString(flagCredential)
	clilog.GetFlag(err)
	cred, err := resolveCredential(arg)
	if err != nil {
		return nil, cred, err
	}
	names := fs.Args()
	out := make([]types.IngesterKind, len(names))
	for i, name := range names {
		k, err := connection.Client.GetIngesterKind(cred.ID, name)
		if err != nil {
			return nil, cred, kindErr(err, name, cred)
		}
		out[i] = k
	}
	return out, cred, nil
}

func getKinds() action.Pair {
	return scaffoldlist.NewListAction(
		"get the variables of a kind",
		"Shows each given kind's variables as the ingesters on one credential registered it: what a runner of that "+
			"kind, bound to that credential, can set, their types and which are required. "+
			"Kind names are case-sensitive.",
		variableRow{},
		func(fs *pflag.FlagSet, _ scaffoldlist.DataParameters) ([]variableRow, error) {
			kinds, _, err := fetchKinds(fs)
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
				Use:     "get",
				Usage:   "get --" + flagCredential + "=" + ft.Mandatory("credential") + " " + ft.Mandatory("kind") + " " + ft.Optional("kind ..."),
				Example: "get --credential edge-hosts Okta",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.String(flagCredential, "", "the credential whose registration of the kind to show, by ID or name")
					return fs
				},
				Requirements: adminOnly,
			},
			DefaultColumns: []string{"Kind", "Name", "Type", "Required", "Enum", "Description"},
			Pretty: func(fs *pflag.FlagSet, _ []string, _ map[string]string, _ scaffoldlist.DataParameters) (string, error) {
				kinds, cred, err := fetchKinds(fs)
				if err != nil {
					return "", err
				}
				var sb strings.Builder
				for _, k := range kinds {
					sb.WriteString(prettyKind(k, cred))
					sb.WriteString("\n")
				}
				return strings.TrimRight(sb.String(), "\n"), nil
			},
			ValidateArgs: func(fs *pflag.FlagSet) (string, error) {
				if inv, err := getArgs("kind names")(fs); inv != "" || err != nil {
					return inv, err
				}
				if arg, err := fs.GetString(flagCredential); err != nil {
					return "", err
				} else if strings.TrimSpace(arg) == "" {
					return "--" + flagCredential + " is required: a kind is read as one credential's ingesters registered it", nil
				}
				return "", nil
			},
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

func prettyKind(k types.IngesterKind, cred types.IngesterCredential) string {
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
			"Credential", withName(cred.ID, map[string]string{cred.ID: cred.Name}),
			"Singleton", yesNo(k.Singleton),
			"Source", kindSource(k)+" plugin",
			"Version", clean(k.Metadata.Version),
			"Description", clean(k.Metadata.Description),
		)},
		section{StylizedTitle: "Documentation", Contents: docs.String()},
		section{StylizedTitle: fmt.Sprintf("Variables[%d]", len(k.Variables)), Contents: prettyVariables(k.Variables, false)},
	)
}
