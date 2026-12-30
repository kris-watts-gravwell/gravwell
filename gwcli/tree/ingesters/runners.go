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
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/uuid"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/bubbles/multiselectlist"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	"github.com/gravwell/gravwell/v4/gwcli/internal/listitem"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet"
	ft "github.com/gravwell/gravwell/v4/gwcli/stylesheet/flagtext"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet/phrases"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffolddelete"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffoldlist"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	flagKind       = "kind"
	flagCredential = "credential"
	flagUnbind     = "unbind"
	flagSet        = "set"
	flagSetFile    = "set-file"
	flagSecret     = "secret"
	flagUnset      = "unset"
	flagClass      = "class"
	flagPool       = "pool"
	flagIngester   = "ingester"
	flagAnyClass   = "any-class"
	flagAnyPool    = "any-pool"
	flagAnyIngest  = "any-ingester"
)

const variableFlagHelp = "Variables are set with --" + flagSet + " NAME=VALUE, once for each. A list takes comma-separated values. " +
	"To keep a secret off the command line and out of shell history, use --" + flagSetFile + " NAME=FILE to read " +
	"the value from a file, or --" + flagSecret + " NAME=SECRET_ID to fill a secret variable from a secret stored " +
	"in Gravwell. See `ingesters kinds get` for a kind's variables."

func newRunnersNav() *cobra.Command {
	const (
		use   string = "runners"
		short string = "manage the configurations ingesters are given"
		long  string = "A runner is one saved configuration of an ingester kind. It is bound to one credential, " +
			"and only ingesters that connect with that credential receive it. Within the credential, a runner can be " +
			"narrowed to ingester classes, a pool or particular ingesters; with no filter, every ingester that " +
			"registered the kind with the credential receives it.\n" +
			"Where a command takes a runner, give its ID or its name."
	)
	return newNav(use, short, long, []string{"runner"},
		listRunners(),
		getRunners(),
		createRunner(),
		updateRunner(),
		deleteRunners(),
	)
}

// runnerRow is one runner as the list shows it.
type runnerRow struct {
	ID           string
	Name         string
	Kind         string
	CredentialID string
	Running      bool
	Singleton    bool
	Orphaned     bool
	Fault        string
	Tasked       int
	Failing      int
	Classes      []string
	Pool         string
	Ingesters    []string
	Version      int64
	UpdatedAt    time.Time
}

func toRunnerRow(r types.IngesterRunner) runnerRow {
	row := runnerRow{
		ID:           r.ID,
		Name:         clean(r.Name),
		Kind:         clean(r.Kind),
		CredentialID: r.CredentialID,
		Running:      r.Running,
		Singleton:    r.Singleton,
		Orphaned:     r.Orphaned,
		Fault:        clean(r.Fault),
		Tasked:       len(r.Tasked),
		Classes:      cleanAll(r.Assigned.Classes),
		Pool:         clean(r.Assigned.Pool),
		Ingesters:    cleanAll(r.Assigned.UUIDs),
		Version:      r.Version,
		UpdatedAt:    r.UpdatedAt,
	}
	for _, st := range r.Statuses {
		if st.Error != "" {
			row.Failing++
		}
	}
	return row
}

func listRunners() action.Pair {
	return scaffoldlist.NewListAction(
		"list runners",
		"Lists the configured runners, whether or not an ingester is running them, and the orphaned runners: those an "+
			"ingester reports on that Gravwell holds no definition for. Tasked counts the ingesters a runner is "+
			"meant for, and Failing those that reported they couldn't load it.",
		runnerRow{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]runnerRow, error) {
			all, err := scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListIngesterRunners)
			if err != nil {
				return nil, err
			}
			rows := make([]runnerRow, len(all))
			for i, r := range all {
				rows[i] = toRunnerRow(r)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions:     scaffold.CommonOptions{Requirements: adminOnly},
			DefaultColumns:    []string{"ID", "Name", "Kind", "Running", "Tasked", "Failing", "Fault"},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no runners exist; create one with `ingesters runners create`",
		})
}

// resolveRunner turns what a person typed, a runner's ID or its name, into the runner.
// Names are unique only within a kind, so a name that two kinds share has to be given as an ID.
func resolveRunner(arg string) (types.IngesterRunner, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return types.IngesterRunner{}, errors.New("a runner ID or name is required")
	}
	if _, err := uuid.Parse(arg); err == nil {
		r, err := connection.Client.GetIngesterRunner(arg)
		if err != nil {
			return r, errors.New(apiErr(err, arg, "runner"))
		}
		return r, nil
	}
	all, err := collect(connection.Client.ListIngesterRunners)
	if err != nil {
		return types.IngesterRunner{}, err
	}
	var found []types.IngesterRunner
	for _, r := range all {
		if r.Name == arg {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		return types.IngesterRunner{}, phrases.ErrUnknownIdentifier(arg, "runner")
	case 1:
		// the listing is a snapshot; read the runner itself so an update is built on its current version
		r, err := connection.Client.GetIngesterRunner(found[0].ID)
		if err != nil {
			return r, errors.New(apiErr(err, found[0].ID, "runner"))
		}
		return r, nil
	}
	ids := make([]string, len(found))
	for i, r := range found {
		ids[i] = fmt.Sprintf("%s (%s)", r.ID, clean(r.Kind))
	}
	return types.IngesterRunner{}, fmt.Errorf("%d runners are named %s; use an ID: %s", len(found), clean(arg), strings.Join(ids, ", "))
}

func fetchRunners(args []string) ([]types.IngesterRunner, error) {
	out := make([]types.IngesterRunner, len(args))
	for i, arg := range args {
		r, err := resolveRunner(arg)
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return out, nil
}

func getRunners() action.Pair {
	return scaffoldlist.NewListAction(
		"get runner details",
		"Shows each given runner: its values, where it is meant to run and what each ingester says about it. "+
			"A secret's value is never shown, only whether one is set.",
		variableRow{},
		func(fs *pflag.FlagSet, _ scaffoldlist.DataParameters) ([]variableRow, error) {
			runners, err := fetchRunners(fs.Args())
			if err != nil {
				return nil, err
			}
			var rows []variableRow
			for _, r := range runners {
				rows = append(rows, toVariableRows(r.Kind, r.Variables)...)
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			CommonOptions: scaffold.CommonOptions{
				Use:          "get",
				Example:      "get okta-production",
				Requirements: adminOnly,
			},
			DefaultColumns: []string{"Kind", "Name", "Type", "RequiredNow", "Value"},
			Pretty: func(fs *pflag.FlagSet, _ []string, _ map[string]string, _ scaffoldlist.DataParameters) (string, error) {
				runners, err := fetchRunners(fs.Args())
				if err != nil {
					return "", err
				}
				names := credentialNames()
				var sb strings.Builder
				for _, r := range runners {
					sb.WriteString(prettyRunner(r, names))
					sb.WriteString("\n")
				}
				return strings.TrimRight(sb.String(), "\n"), nil
			},
			ValidateArgs:      getArgs("runner IDs or names"),
			QueryOptionsFlags: scaffold.QOOmit{Everything: true},
		})
}

func prettyRunner(r types.IngesterRunner, names map[string]string) string {
	const w = 12
	state := stylesheet.Cur.TertiaryText.Render("not running")
	switch {
	case r.Orphaned:
		state = stylesheet.Cur.ErrorText.Render("orphaned") + ": an ingester reports on it, but Gravwell holds no definition"
	case r.Running:
		state = stylesheet.Cur.SecondaryText.Render("running")
	}
	fault := ""
	if r.Fault != "" {
		fault = stylesheet.Cur.ErrorText.Render(clean(r.Fault))
	}
	filter := func(l []string) string {
		if len(l) == 0 {
			return stylesheet.Cur.TertiaryText.Render("(any)")
		}
		return strings.Join(cleanAll(l), ", ")
	}
	pool := clean(r.Assigned.Pool)
	if pool == "" {
		pool = stylesheet.Cur.TertiaryText.Render("(any)")
	}

	var statuses strings.Builder
	for i, st := range r.Statuses {
		if i > 0 {
			statuses.WriteString("\n")
		}
		verdict := "no report yet"
		switch {
		case st.Error != "":
			verdict = stylesheet.Cur.ErrorText.Render("failed to load: " + clean(st.Error))
		case st.Reported:
			verdict = "loaded"
		}
		conn := "not connected"
		if st.Connected {
			conn = "connected"
		}
		statuses.WriteString(fmt.Sprintf("%s  %s, %s", st.Ingester, conn, verdict))
		statuses.WriteString("\n  credential " + withName(st.CredentialID, names))
		if c := clean(st.Class); c != "" {
			statuses.WriteString(", class " + c)
		}
		if !st.Since.IsZero() {
			statuses.WriteString(", since " + fmtTime(st.Since, ""))
		}
	}

	return box(r.Name, prettyWidth,
		section{StylizedTitle: "Runner", Contents: fields(w,
			"ID", r.ID,
			"Name", clean(r.Name),
			"Kind", clean(r.Kind),
			"Credential", withName(r.CredentialID, names),
			"Singleton", yesNo(r.Singleton),
			"State", state,
			"Fault", fault,
			"Version", fmt.Sprintf("%d", r.Version),
			"Updated", fmtTime(r.UpdatedAt, ""),
		)},
		section{StylizedTitle: "Assignment", Contents: fields(w,
			"Classes", filter(r.Assigned.Classes),
			"Pool", pool,
			"Ingesters", filter(r.Assigned.UUIDs),
			"Tasked", orNone(r.Tasked),
		)},
		section{StylizedTitle: fmt.Sprintf("Variables[%d]", len(r.Variables)), Contents: prettyVariables(r.Variables, true)},
		section{StylizedTitle: fmt.Sprintf("Ingesters[%d]", len(r.Statuses)), Contents: statuses.String()},
	)
}

// variableFlags installs the flags that change a runner's variables.
func variableFlags(fs *pflag.FlagSet, update bool) {
	fs.StringArray(flagSet, nil, "set a variable, as NAME=VALUE. Repeat it for each variable")
	fs.StringArray(flagSetFile, nil, "set a variable to the contents of a file, as NAME=FILE. One trailing line break is dropped")
	fs.StringArray(flagSecret, nil, "fill a secret variable from a secret stored in Gravwell, as NAME=SECRET_ID")
	if update {
		fs.StringArray(flagUnset, nil, "remove a variable's value, by NAME. Repeat it for each variable")
	}
}

// variableChangesFrom reads the variable flags.
func variableChangesFrom(fs *pflag.FlagSet, update bool) (ch variableChanges, err error) {
	raw, err := fs.GetStringArray(flagSet)
	clilog.GetFlag(err)
	if ch.set, err = parseAssignments(flagSet, raw); err != nil {
		return ch, err
	}
	raw, err = fs.GetStringArray(flagSetFile)
	clilog.GetFlag(err)
	files, err := parseAssignments(flagSetFile, raw)
	if err != nil {
		return ch, err
	}
	if files, err = readValueFiles(flagSetFile, files); err != nil {
		return ch, err
	}
	ch.set = append(ch.set, files...)
	raw, err = fs.GetStringArray(flagSecret)
	clilog.GetFlag(err)
	if ch.secrets, err = parseAssignments(flagSecret, raw); err != nil {
		return ch, err
	}
	if update {
		ch.unset, err = fs.GetStringArray(flagUnset)
		clilog.GetFlag(err)
		for i, name := range ch.unset {
			if ch.unset[i] = strings.TrimSpace(name); ch.unset[i] == "" {
				return ch, fmt.Errorf("--%s takes a variable's name", flagUnset)
			}
		}
	}
	return ch, nil
}

// ingesterIDs checks that each value of --ingester is a UUID, so a mistyped one fails here and not as a runner
// that silently reaches nothing.
func ingesterIDs(fs *pflag.FlagSet) ([]string, error) {
	ids, err := fs.GetStringSlice(flagIngester)
	clilog.GetFlag(err)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		u, err := uuid.Parse(strings.TrimSpace(id))
		if err != nil {
			return nil, fmt.Errorf("--%s takes an ingester's UUID, not %q", flagIngester, id)
		}
		out = append(out, u.String())
	}
	return out, nil
}

func trimmed(l []string) []string {
	out := make([]string, 0, len(l))
	for _, s := range l {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func describeRunner(verb string, r types.IngesterRunner) scaffold.Result {
	msg := fmt.Sprintf("%s runner %s (ID: %s, kind %s)", verb, clean(r.Name), r.ID, clean(r.Kind))
	switch {
	case r.CredentialID == "":
		msg += "\nit isn't bound to a credential, so it reaches no ingester"
	case len(r.Tasked) == 0:
		msg += "\nno ingester is tasked with it yet"
	default:
		msg += fmt.Sprintf("\ntasked to %d ingester(s): %s", len(r.Tasked), strings.Join(r.Tasked, ", "))
	}
	if r.Fault != "" {
		msg += "\nfault: " + clean(r.Fault)
	}
	return scaffold.Result{Output: msg, Success: true}
}

func createRunner() action.Pair {
	return scaffold.NewBasicAction("create",
		"create a runner",
		"Stores a new runner, bound to one credential, and pushes it to every connected ingester it is meant for. "+
			"The runner is stored whether or not an ingester accepts it; `get` shows what each ingester reports.\n"+
			variableFlagHelp+"\n"+
			"With no --"+flagClass+", --"+flagPool+" or --"+flagIngester+", every ingester that registered the kind with the "+
			"credential receives the runner. A runner of a singleton kind runs on exactly one ingester: name it with "+
			"--"+flagIngester+", or let Gravwell pick one.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			fail := func(err error) ([]scaffold.Result, tea.Cmd) {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			name, err := fs.GetString(ft.Name.Name())
			clilog.GetFlag(err)
			kindName, err := fs.GetString(flagKind)
			clilog.GetFlag(err)
			credArg, err := fs.GetString(flagCredential)
			clilog.GetFlag(err)
			classes, err := fs.GetStringSlice(flagClass)
			clilog.GetFlag(err)
			pool, err := fs.GetString(flagPool)
			clilog.GetFlag(err)

			ings, err := ingesterIDs(fs)
			if err != nil {
				return fail(err)
			}
			ch, err := variableChangesFrom(fs, false)
			if err != nil {
				return fail(err)
			}
			// the credential comes first: the kind is read as that credential's ingesters registered it,
			// which is what the runner is checked against, and another credential's registration says nothing
			cred, err := resolveCredential(credArg)
			if err != nil {
				return fail(err)
			}
			kind, err := connection.Client.GetIngesterKind(cred.ID, kindName)
			if err != nil {
				return fail(kindErr(err, kindName, cred))
			}
			vars, err := buildVariables(kind.Kind, kind.Variables, ch, false)
			if err != nil {
				return fail(err)
			}

			req := types.IngesterRunnerCreate{
				Name:         strings.TrimSpace(name),
				Kind:         kind.Kind,
				CredentialID: cred.ID,
			}
			if len(vars) > 0 {
				req.Variables = vars
			}
			classes, pool = trimmed(classes), strings.TrimSpace(pool)
			if len(classes) > 0 || pool != "" || len(ings) > 0 {
				req.Assigned = &types.IngesterRunnerAssignment{Classes: classes, Pool: pool, UUIDs: ings}
			}
			r, err := connection.Client.CreateIngesterRunner(req)
			if err != nil {
				return fail(fmt.Errorf("failed to create the runner: %w", err))
			}
			results := []scaffold.Result{describeRunner("created", r)}
			if cred.Revoked() {
				results = append(results, ok("note: credential %s is revoked, so no ingester receives the runner until it is regenerated", clean(cred.Name)))
			}
			return results, nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage: "create --" + ft.Name.Name() + "=" + ft.Mandatory("name") + " --" + flagKind + "=" + ft.Mandatory("kind") +
					" --" + flagCredential + "=" + ft.Mandatory("credential") + " " + ft.Optional("--"+flagSet+" NAME=VALUE ...") + " " + ft.Optional("FLAGS"),
				Example: "create --name okta-production --kind Okta --credential edge-hosts --set Domain=example.okta.com --set-file Token=./okta.token",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.StringP(ft.Name.Name(), ft.Name.Shorthand(), "", "the runner's name, unique among runners of its kind")
					fs.String(flagKind, "", "the kind to configure. It can't be changed later")
					fs.String(flagCredential, "", "the credential to bind the runner to, by ID or name")
					variableFlags(fs, false)
					fs.StringSlice(flagClass, nil, "limit the runner to ingesters of these classes")
					fs.String(flagPool, "", "limit the runner to the ingesters in this pool")
					fs.StringSlice(flagIngester, nil, "limit the runner to these ingesters, by UUID. For a singleton, the one ingester to run it")
					return fs
				},
				Requirements: adminOnly,
			},
			ValidateArgs: func(fs *pflag.FlagSet) (string, error) {
				if fs.NArg() > 0 {
					return "create takes flags only; unexpected argument " + fs.Arg(0), nil
				}
				for _, name := range []string{ft.Name.Name(), flagKind, flagCredential} {
					if v, err := fs.GetString(name); err != nil {
						return "", err
					} else if strings.TrimSpace(v) == "" {
						return "--" + name + " is required", nil
					}
				}
				return "", nil
			},
		})
}

// runnerPatchFrom builds the change a command asks for. r is the runner as it was just read.
func runnerPatchFrom(fs *pflag.FlagSet, r types.IngesterRunner) (types.IngesterRunnerPatch, error) {
	var p types.IngesterRunnerPatch

	if fs.Changed(ft.Name.Name()) {
		name, err := fs.GetString(ft.Name.Name())
		clilog.GetFlag(err)
		if name = strings.TrimSpace(name); name == "" {
			return p, errors.New("a runner's name can't be empty")
		}
		p.Name.Set(name)
	}

	unbind, err := fs.GetBool(flagUnbind)
	clilog.GetFlag(err)
	switch {
	case unbind && fs.Changed(flagCredential):
		return p, fmt.Errorf("give --%s or --%s, not both", flagCredential, flagUnbind)
	case unbind:
		p.CredentialID.Set(nil)
	case fs.Changed(flagCredential):
		arg, err := fs.GetString(flagCredential)
		clilog.GetFlag(err)
		cred, err := resolveCredential(arg)
		if err != nil {
			return p, err
		}
		p.CredentialID.Set(&cred.ID)
	}

	// each filter is either replaced or removed, never both
	for _, pair := range [][2]string{{flagClass, flagAnyClass}, {flagPool, flagAnyPool}, {flagIngester, flagAnyIngest}} {
		clear, err := fs.GetBool(pair[1])
		clilog.GetFlag(err)
		if clear && fs.Changed(pair[0]) {
			return p, fmt.Errorf("give --%s or --%s, not both", pair[0], pair[1])
		}
	}
	if clear, _ := fs.GetBool(flagAnyClass); clear {
		p.Assigned.Classes.Set([]string{})
	} else if fs.Changed(flagClass) {
		classes, err := fs.GetStringSlice(flagClass)
		clilog.GetFlag(err)
		if classes = trimmed(classes); len(classes) == 0 {
			return p, fmt.Errorf("--%s needs a class; use --%s to remove the filter", flagClass, flagAnyClass)
		}
		p.Assigned.Classes.Set(classes)
	}
	if clear, _ := fs.GetBool(flagAnyPool); clear {
		p.Assigned.Pool.Set("")
	} else if fs.Changed(flagPool) {
		pool, err := fs.GetString(flagPool)
		clilog.GetFlag(err)
		if pool = strings.TrimSpace(pool); pool == "" {
			return p, fmt.Errorf("--%s needs a pool; use --%s to remove the filter", flagPool, flagAnyPool)
		}
		p.Assigned.Pool.Set(pool)
	}
	if clear, _ := fs.GetBool(flagAnyIngest); clear {
		if r.Singleton {
			// for a singleton an empty list keeps the pin, so this would report success and change nothing
			return p, fmt.Errorf("--%s can't be used on a singleton runner: it always runs on one ingester. "+
				"Use --%s to move it", flagAnyIngest, flagIngester)
		}
		p.Assigned.UUIDs.Set([]string{})
	} else if fs.Changed(flagIngester) {
		ings, err := ingesterIDs(fs)
		if err != nil {
			return p, err
		}
		if len(ings) == 0 {
			return p, fmt.Errorf("--%s needs a UUID; use --%s to remove the filter", flagIngester, flagAnyIngest)
		}
		if r.Singleton && len(ings) > 1 {
			return p, errors.New("a singleton runner runs on exactly one ingester; give one UUID")
		}
		p.Assigned.UUIDs.Set(ings)
	}

	ch, err := variableChangesFrom(fs, true)
	if err != nil {
		return p, err
	}
	if !ch.empty() {
		vars, err := buildVariables(r.Kind, r.Variables, ch, true)
		if err != nil {
			return p, err
		}
		p.Variables.Set(vars)
		// the values sent back were read at this version: refuse to overwrite a change made since
		p.Version = r.Version
	}

	if !p.Name.IsSet() && !p.CredentialID.IsSet() && !p.Variables.IsSet() && p.Assigned.IsZero() {
		return p, errNoChanges
	}
	return p, nil
}

func updateRunner() action.Pair {
	return scaffold.NewBasicAction("update",
		"change a runner",
		"Changes a runner's name, credential, values or assignment, and pushes it to every connected ingester it is "+
			"meant for. Only what you give changes. A runner's kind can't change: delete the runner and create another.\n"+
			variableFlagHelp+" --"+flagUnset+" NAME removes a value.\n"+
			"When variables change, the runner's other values are sent back as they were read, and the update is "+
			"refused if the runner was stored in the meantime; run the command again if that happens.\n"+
			"--"+flagAnyClass+", --"+flagAnyPool+" and --"+flagAnyIngest+" remove a filter.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			r, err := resolveRunner(fs.Arg(0))
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			if r.Orphaned {
				return []scaffold.Result{failed("runner %s is orphaned: an ingester reports on it, but Gravwell holds no "+
					"definition for it, so there is nothing to update", r.ID)}, nil
			}
			patch, err := runnerPatchFrom(fs, r)
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			updated, err := connection.Client.UpdateIngesterRunner(r.ID, patch)
			if err != nil {
				return []scaffold.Result{failed("%s", apiErr(err, r.ID, "runner"))}, nil
			}
			return []scaffold.Result{describeRunner("updated", updated)}, nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage:   "update " + ft.Optional("FLAGS") + " " + ft.Mandatory("runner"),
				Example: "update --set Batch-Size=500 --unset Proxy okta-production",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.StringP(ft.Name.Name(), ft.Name.Shorthand(), "", "the runner's new name")
					fs.String(flagCredential, "", "bind the runner to this credential instead, by ID or name")
					fs.Bool(flagUnbind, false, "unbind the runner from its credential. It is kept, and reaches no ingester until it is bound again")
					variableFlags(fs, true)
					fs.StringSlice(flagClass, nil, "limit the runner to ingesters of these classes, replacing the classes it had")
					fs.Bool(flagAnyClass, false, "stop limiting the runner by class")
					fs.String(flagPool, "", "limit the runner to the ingesters in this pool")
					fs.Bool(flagAnyPool, false, "stop limiting the runner by pool")
					fs.StringSlice(flagIngester, nil, "limit the runner to these ingesters, by UUID. For a singleton, the one ingester to move it to")
					fs.Bool(flagAnyIngest, false, "stop limiting the runner to particular ingesters")
					return fs
				},
				Requirements: adminOnly,
			},
			ValidateArgs: needArgs("runner ID or name", true),
		})
}

func deleteRunners() action.Pair {
	return scaffolddelete.NewDeleteAction("runner",
		func(dryrun bool, id string, _ *pflag.FlagSet) error {
			if dryrun {
				_, err := connection.Client.GetIngesterRunner(id)
				return err
			}
			return connection.Client.DeleteIngesterRunner(id)
		},
		func(scaffolddelete.DataParameters) ([]multiselectlist.SelectableItem[string], error) {
			all, err := collect(connection.Client.ListIngesterRunners)
			if err != nil {
				return nil, err
			}
			items := make([]multiselectlist.SelectableItem[string], 0, len(all))
			for _, r := range all {
				if r.Orphaned { // Gravwell holds nothing to delete
					continue
				}
				state := "not running"
				if r.Running {
					state = "running"
				}
				items = append(items, &listitem.Generic{
					ID_:        r.ID,
					Name:       clean(r.Name),
					SecondLine: fmt.Sprintf("kind %s, %s", clean(r.Kind), state),
				})
			}
			return items, nil
		},
		scaffolddelete.Options{
			CommonOptions: scaffold.CommonOptions{
				Long: "Delete one or more runners, by ID or selection. Nothing is pushed: each ingester drops the runner " +
					"the next time it polls, so it stops within one poll interval.",
				Requirements: adminOnly,
			},
		})
}
