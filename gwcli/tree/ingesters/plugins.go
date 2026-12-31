/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gravwell/gravwell/v4/client"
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
	flagOfferAll    = "all"
	flagOfferNone   = "none"
	flagWithRunners = "with-runners"
	flagForce       = "force"

	unsignedNote = "it isn't signed, so only an ingester whose own configuration allows unsigned plugins runs it"
)

func newPluginsNav() *cobra.Command {
	const (
		use   string = "plugins"
		short string = "manage the plugins delivered to ingesters"
		long  string = "A delivered plugin is code that Gravwell stores and hands to the ingesters that ask for it. " +
			"There is one plugin for each kind, with any number of stored versions, and at most one version is " +
			"enabled: the one ingesters are offered.\n" +
			"Gravwell never runs a plugin, and it doesn't decide whether an ingester does. An ingester takes " +
			"delivered plugins only if its own configuration says so, and checks each one against the signing keys " +
			"listed there.\n" +
			"Plugin archives are built and signed with the gwjs tool. " +
			"Where a command takes a plugin, give its kind, which is case-sensitive."
	)
	return newNav(use, short, long, []string{"plugin"},
		listPlugins(),
		getPlugins(),
		showPluginManifest(),
		showPluginLicense(),
		uploadPlugins(),
		enablePlugin(),
		disablePlugins(),
		offerPlugin(),
		deletePluginVersion(),
		deletePlugins(),
	)
}

// pluginErr words a failed call about plugins. A refusal says what was wrong in the server's words, without the
// status and JSON around them.
func pluginErr(err error, id, thing string) error {
	if phrases.IsNotFoundErr(err) {
		return phrases.ErrUnknownIdentifier(clean(id), thing)
	}
	if pe, ok := client.AsIngesterPluginError(err); ok {
		return errors.New(clean(pe.Error))
	}
	return fmt.Errorf("%s %s: %w", thing, clean(id), err)
}

// pluginListErr words a failed listing about plugins. A webserver that holds no plugins, or has ingester
// configuration off, refuses every one of these calls, and its own words say so best.
func pluginListErr(err error, what string) error {
	if pe, ok := client.AsIngesterPluginError(err); ok {
		return errors.New(clean(pe.Error))
	}
	return fmt.Errorf("failed to list %s: %w", what, err)
}

// pluginVersions returns every stored version, by kind, newest upload first.
func pluginVersions() (map[string][]types.IngesterPluginVersion, error) {
	all, err := collect(connection.Client.ListIngesterPluginVersions)
	if err != nil {
		return nil, pluginListErr(err, "plugin versions")
	}
	byKind := map[string][]types.IngesterPluginVersion{}
	for _, v := range all {
		byKind[v.Kind] = append(byKind[v.Kind], v)
	}
	for _, vs := range byKind {
		slices.SortStableFunc(vs, func(a, b types.IngesterPluginVersion) int { return b.UploadedAt.Compare(a.UploadedAt) })
	}
	return byKind, nil
}

// resolvePluginVersion turns what a person typed, a plugin's version number or a digest, into the stored version.
// Only the given kind's versions are considered, so a digest of another plugin isn't taken for one of this one.
func resolvePluginVersion(kind, arg string) (types.IngesterPluginVersion, error) {
	byKind, err := pluginVersions()
	if err != nil {
		return types.IngesterPluginVersion{}, err
	}
	vs, ok := byKind[kind]
	if !ok {
		return types.IngesterPluginVersion{}, phrases.ErrUnknownIdentifier(clean(kind), "ingester plugin")
	}
	have := make([]string, len(vs))
	for i, v := range vs {
		if v.Version == arg || v.Digest == arg {
			return v, nil
		}
		have[i] = clean(v.Version)
	}
	return types.IngesterPluginVersion{}, fmt.Errorf("%s is not a stored version of %s, which has %s",
		clean(arg), clean(kind), strings.Join(have, ", "))
}

// offeredTo says in words who a plugin is offered to.
func offeredTo(p types.IngesterPlugin, names map[string]string) string {
	if p.OfferAll {
		return "every credential"
	} else if len(p.CredentialIDs) == 0 {
		return "no credential"
	}
	out := make([]string, len(p.CredentialIDs))
	for i, id := range p.CredentialIDs {
		if out[i] = clean(names[id]); out[i] == "" {
			out[i] = clean(id)
		}
	}
	return strings.Join(out, ", ")
}

// pluginRow is one plugin as the list shows it.
type pluginRow struct {
	Kind          string
	ID            string
	Enabled       bool
	Version       string // of the enabled version
	Signed        bool   // the enabled version
	OfferedTo     string
	Versions      int
	EnabledDigest string
}

func listPlugins() action.Pair {
	return scaffoldlist.NewListAction(
		"list delivered plugins",
		"Lists the plugins Gravwell holds for ingesters, with the version each has enabled and who it is offered to.",
		pluginRow{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]pluginRow, error) {
			all, err := scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListIngesterPlugins)
			if err != nil {
				return nil, pluginListErr(err, "plugins")
			}
			byKind, err := pluginVersions()
			if err != nil {
				return nil, err
			}
			names := credentialNames()
			rows := make([]pluginRow, len(all))
			for i, p := range all {
				rows[i] = pluginRow{
					Kind:          clean(p.Kind),
					ID:            clean(p.ID),
					Enabled:       p.Enabled(),
					OfferedTo:     offeredTo(p, names),
					Versions:      len(byKind[p.Kind]),
					EnabledDigest: p.EnabledDigest,
				}
				for _, v := range byKind[p.Kind] {
					if p.Enabled() && v.Digest == p.EnabledDigest {
						rows[i].Version, rows[i].Signed = clean(v.Version), v.Signed
					}
				}
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			Requirements:      adminOnly,
			DefaultColumns:    []string{"Kind", "Enabled", "Version", "Signed", "OfferedTo", "Versions"},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no plugin has been uploaded",
		})
}

// pluginVersionRow is one stored version of a plugin.
type pluginVersionRow struct {
	Kind       string
	Version    string
	Enabled    bool
	Signed     bool
	KeyID      string
	Size       int64
	UploadedAt time.Time
	Digest     string
	PluginID   string
	Engine     string
	API        int
}

func toPluginVersionRow(v types.IngesterPluginVersion) pluginVersionRow {
	return pluginVersionRow{
		Kind:       clean(v.Kind),
		Version:    clean(v.Version),
		Enabled:    v.Enabled,
		Signed:     v.Signed,
		KeyID:      clean(v.KeyID),
		Size:       v.Size,
		UploadedAt: v.UploadedAt,
		Digest:     v.Digest,
		PluginID:   clean(v.PluginID),
		Engine:     clean(v.Engine),
		API:        v.API,
	}
}

func getPlugins() action.Pair {
	return scaffoldlist.NewListAction(
		"get plugin details",
		"Shows each given plugin: its stored versions, who it is offered to, and what each ingester that was offered "+
			"it did with it. An ingester that doesn't take delivered plugins isn't shown.",
		pluginVersionRow{},
		func(fs *pflag.FlagSet, _ scaffoldlist.DataParameters) ([]pluginVersionRow, error) {
			byKind, err := pluginVersions()
			if err != nil {
				return nil, err
			}
			var rows []pluginVersionRow
			for _, kind := range fs.Args() {
				vs, ok := byKind[kind]
				if !ok {
					return nil, phrases.ErrUnknownIdentifier(clean(kind), "ingester plugin")
				}
				for _, v := range vs {
					rows = append(rows, toPluginVersionRow(v))
				}
			}
			return rows, nil
		},
		nil,
		scaffoldlist.Options{
			Use:            "get",
			Example:        "get ThinkstCanary",
			Requirements:   adminOnly,
			DefaultColumns: []string{"Kind", "Version", "Enabled", "Signed", "KeyID", "Size", "UploadedAt", "Digest"},
			Pretty: func(fs *pflag.FlagSet, _ []string, _ map[string]string, _ scaffoldlist.DataParameters) (string, error) {
				plugins := make([]types.IngesterPlugin, fs.NArg())
				for i, kind := range fs.Args() {
					p, err := connection.Client.GetIngesterPlugin(kind)
					if err != nil {
						return "", pluginErr(err, kind, "ingester plugin")
					}
					plugins[i] = p
				}
				byKind, err := pluginVersions()
				if err != nil {
					return "", err
				}
				ings, err := collect(connection.Client.ListDynamicIngesters)
				if err != nil {
					return "", fmt.Errorf("failed to list ingesters: %w", err)
				}
				names := credentialNames()
				var sb strings.Builder
				for _, p := range plugins {
					sb.WriteString(prettyPlugin(p, byKind[p.Kind], ings, names))
					sb.WriteString("\n")
				}
				return strings.TrimRight(sb.String(), "\n"), nil
			},
			ValidateArgs:      getArgs("plugin kinds"),
			QueryOptionsFlags: scaffold.QOOmit{Everything: true},
		})
}

// prettyPluginStatus says in words what an ingester did with a plugin.
func prettyPluginStatus(st types.IngesterPluginStatus, enabled string) string {
	switch st.State {
	case types.IngesterPluginLoaded:
		s := stylesheet.Cur.SecondaryText.Render("running") + " " + clean(st.Version)
		if st.Digest != enabled {
			s += ", which isn't the enabled version"
		}
		if !st.Trusted {
			s += ", with no signature from a key it trusts"
		}
		return s
	case types.IngesterPluginSuperseded:
		s := "runs its compiled-in plugin instead"
		if st.CompiledVersion != "" {
			s += ", " + clean(st.CompiledVersion)
		}
		return s
	case types.IngesterPluginRefused:
		return stylesheet.Cur.ErrorText.Render("refused") + " " + clean(st.Version) + ": " + clean(st.Error)
	}
	return clean(st.State) + " " + clean(st.Version)
}

func prettyPlugin(p types.IngesterPlugin, versions []types.IngesterPluginVersion, ings []types.DynamicIngester, names map[string]string) string {
	enabled := stylesheet.Cur.TertiaryText.Render("(disabled)")
	var vs strings.Builder
	for i, v := range versions {
		if i > 0 {
			vs.WriteString("\n")
		}
		vs.WriteString(stylesheet.Cur.PrimaryText.Bold(true).Render(clean(v.Version)))
		if v.Digest == p.EnabledDigest {
			enabled = clean(v.Version)
			vs.WriteString(" " + stylesheet.Cur.SecondaryText.Render("enabled"))
		}
		vs.WriteString("\n  uploaded " + fmtTime(v.UploadedAt, "unknown"))
		if v.Signed {
			vs.WriteString("\n  signed by key " + clean(v.KeyID))
		} else {
			vs.WriteString("\n  " + stylesheet.Cur.ErrorText.Render("not signed"))
		}
		vs.WriteString("\n  " + clean(v.Digest))
	}
	var reports strings.Builder
	for _, di := range ings {
		for _, reg := range di.Registrations {
			if reg.PluginReport == nil {
				continue
			}
			for _, st := range reg.PluginReport.Plugins {
				if st.Kind != p.Kind {
					continue
				}
				if reports.Len() > 0 {
					reports.WriteString("\n")
				}
				reports.WriteString(clean(di.UUID) + "\n  credential " + withName(reg.CredentialID, names) +
					"\n  " + prettyPluginStatus(st, p.EnabledDigest))
			}
		}
	}
	return box(p.Kind, prettyWidth,
		section{StylizedTitle: "Plugin", Contents: fields(12,
			"Kind", clean(p.Kind),
			"ID", clean(p.ID),
			"Enabled", enabled,
			"Offered to", offeredTo(p, names),
		)},
		section{StylizedTitle: fmt.Sprintf("Versions[%d]", len(versions)), Contents: vs.String()},
		section{StylizedTitle: "Ingesters", Contents: reports.String()},
	)
}

// twoArgs wants a plugin's kind and one of its versions.
func twoArgs(fs *pflag.FlagSet) (string, error) {
	if fs.NArg() != 2 {
		return "give a plugin's kind and one of its versions", nil
	}
	return "", nil
}

// pluginManifest fetches a version's manifest. The digest is the SHA-256 of these bytes, so what is reviewed is what
// gets enabled.
func pluginManifest(v types.IngesterPluginVersion) ([]byte, error) {
	m, err := connection.Client.GetIngesterPluginManifest(v.Digest)
	if err != nil {
		return nil, pluginErr(err, v.Digest, "plugin version")
	}
	if digestHex(m) != v.Digest {
		return nil, fmt.Errorf("the manifest received doesn't match digest %s, so it isn't shown", v.Digest)
	}
	return m, nil
}

// pluginLicense fetches a version's license, which is held to the digest its manifest names.
func pluginLicense(v types.IngesterPluginVersion) ([]byte, error) {
	m, err := pluginManifest(v)
	if err != nil {
		return nil, err
	}
	var pins struct {
		License string `json:"licenseSHA256"`
	}
	if err = json.Unmarshal(m, &pins); err != nil {
		return nil, fmt.Errorf("failed to read the manifest: %w", err)
	}
	l, err := connection.Client.GetIngesterPluginLicense(v.Digest)
	if err != nil {
		return nil, pluginErr(err, v.Digest, "plugin version")
	}
	if digestHex(l) != pins.License {
		return nil, errors.New("the license received isn't the one the manifest names, so it isn't shown")
	}
	return l, nil
}

func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// showPluginFile prints one of a version's text files, line by line and without control characters.
func showPluginFile(fetch func(types.IngesterPluginVersion) ([]byte, error)) func(*pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
	return func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
		v, err := resolvePluginVersion(fs.Arg(0), fs.Arg(1))
		if err != nil {
			return []scaffold.Result{failed("%v", err)}, nil
		}
		b, err := fetch(v)
		if err != nil {
			return []scaffold.Result{failed("%v", err)}, nil
		}
		lines := strings.Split(strings.TrimRight(string(b), "\r\n"), "\n")
		return []scaffold.Result{ok("%s", strings.Join(cleanAll(lines), "\n"))}, nil
	}
}

func showPluginLicense() action.Pair {
	return scaffold.NewBasicAction("license",
		"show a plugin version's license",
		"Prints the license one stored version was published under.",
		showPluginFile(pluginLicense),
		scaffold.BasicOptions{
			Usage:        "license " + ft.Mandatory("kind") + " " + ft.Mandatory("version"),
			Example:      "license ThinkstCanary 1.2.0",
			Requirements: adminOnly,
			ValidateArgs: twoArgs,
		})
}

func showPluginManifest() action.Pair {
	return scaffold.NewBasicAction("manifest",
		"show what a plugin version may do",
		"Prints the manifest of one stored version. It lists the hosts the plugin may call, the tags it may write, the "+
			"variables it takes and its limits, so read it before you enable a version.",
		showPluginFile(pluginManifest),
		scaffold.BasicOptions{
			Usage:        "manifest " + ft.Mandatory("kind") + " " + ft.Mandatory("version"),
			Example:      "manifest ThinkstCanary 1.2.0",
			Requirements: adminOnly,
			ValidateArgs: twoArgs,
		})
}

// readPluginArchive reads an archive to upload. limit is the most the server takes, and 0 if it didn't say.
func readPluginArchive(path string, limit uint64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", path)
	} else if limit > 0 && uint64(fi.Size()) > limit {
		return nil, fmt.Errorf("%s is %d bytes, and a plugin can be at most %d", path, fi.Size(), limit)
	}
	return os.ReadFile(path)
}

func uploadPlugins() action.Pair {
	return scaffold.NewBasicAction("upload",
		"upload plugin archives",
		"Stores each given .gwplugin archive. Gravwell checks an archive without running anything in it.\n"+
			"Uploading a version doesn't enable it: nothing runs it until you do, with `enable`. A new plugin starts "+
			"disabled and offered to every credential.\n"+
			"Uploading a version that is already stored changes nothing, except that a signature is added to a version "+
			"stored without one.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			var limit uint64
			if gs, err := connection.Client.GetGuiSettings(); err != nil {
				// only an early check depends on it, and the server makes the same one
				clilog.Writer.Warnf("failed to read the plugin size limit: %v", err)
			} else if gs.IngesterPlugins {
				limit = gs.MaxIngesterPluginSize
			}
			return each(fs, func(path string) scaffold.Result {
				archive, err := readPluginArchive(path, limit)
				if err != nil {
					return failed("%v", err)
				}
				v, err := connection.Client.UploadIngesterPluginVersion(archive)
				if err != nil {
					if pe, ok := client.AsIngesterPluginError(err); ok {
						return failed("%s was refused: %s", path, clean(pe.Error))
					}
					return failed("failed to upload %s: %v", path, err)
				}
				msg := fmt.Sprintf("stored %s %s (digest: %s)", clean(v.Kind), clean(v.Version), v.Digest)
				if v.Signed {
					msg += "\nsigned by key " + clean(v.KeyID)
				} else {
					msg += "\n" + unsignedNote
				}
				if v.Enabled {
					msg += "\nthis version is enabled"
				} else {
					msg += fmt.Sprintf("\nit isn't enabled: review it with `manifest %s %s`, then `enable %s %s`",
						clean(v.Kind), clean(v.Version), clean(v.Kind), clean(v.Version))
				}
				return ok("%s", msg)
			}), nil
		},
		scaffold.BasicOptions{
			Usage:        "upload " + ft.VariadicArgs("file", true),
			Example:      "upload ThinkstCanary-1.2.0.gwplugin",
			Requirements: adminOnly,
			ValidateArgs: needArgs("plugin archive", false),
		})
}

func enablePlugin() action.Pair {
	return scaffold.NewBasicAction("enable",
		"enable a version of a plugin",
		"Makes one stored version the one ingesters are offered. This is how every ingester that runs the plugin is "+
			"upgraded or rolled back: each fetches the version, checks it and restarts the kind's runners on it.\n"+
			"An ingester that refuses the version keeps running the one it had; `get` shows why. An ingester with the "+
			"kind compiled in at an equal or higher version runs that instead.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			v, err := resolvePluginVersion(fs.Arg(0), fs.Arg(1))
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			p, err := connection.Client.UpdateIngesterPlugin(v.Kind, types.IngesterPluginPatch{EnabledDigest: types.NewOptional(&v.Digest)})
			if err != nil {
				return []scaffold.Result{failed("%v", pluginErr(err, v.Kind, "ingester plugin"))}, nil
			}
			msg := fmt.Sprintf("enabled %s %s, offered to %s", clean(p.Kind), clean(v.Version), offeredTo(p, credentialNames()))
			if !v.Signed {
				msg += "\nnote: " + unsignedNote
			}
			return []scaffold.Result{ok("%s", msg)}, nil
		},
		scaffold.BasicOptions{
			Usage:        "enable " + ft.Mandatory("kind") + " " + ft.Mandatory("version"),
			Example:      "enable ThinkstCanary 1.2.0",
			Requirements: adminOnly,
			ValidateArgs: twoArgs,
		})
}

func disablePlugins() action.Pair {
	return scaffold.NewBasicAction("disable",
		"stop offering plugins",
		"Stops each given plugin being offered. Every ingester running it stops its runners and deletes its copy. "+
			"The plugin, its versions and its runners are kept, so enabling a version starts them again.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			return each(fs, func(kind string) scaffold.Result {
				p, err := connection.Client.UpdateIngesterPlugin(kind, types.IngesterPluginPatch{EnabledDigest: types.NewOptional[*string](nil)})
				if err != nil {
					return failed("%v", pluginErr(err, kind, "ingester plugin"))
				}
				return ok("disabled %s", clean(p.Kind))
			}), nil
		},
		scaffold.BasicOptions{
			Usage:        "disable " + ft.VariadicArgs("kind", true),
			Example:      "disable ThinkstCanary",
			Requirements: adminOnly,
			ValidateArgs: needArgs("plugin kind", false),
		})
}

func offerPlugin() action.Pair {
	return scaffold.NewBasicAction("offer",
		"choose which credentials a plugin is offered to",
		"Sets which ingesters are offered a plugin, by the credential they connect with. It replaces who the plugin was "+
			"offered to before. An ingester that is no longer offered the plugin stops its runners and deletes its copy.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			all, err := fs.GetBool(flagOfferAll)
			clilog.GetFlag(err)
			args, err := fs.GetStringSlice(flagCredential)
			clilog.GetFlag(err)

			patch := types.IngesterPluginPatch{OfferAll: types.NewOptional(all)}
			if !all {
				ids := []string{}
				for _, arg := range args {
					cred, err := resolveCredential(arg)
					if err != nil {
						return []scaffold.Result{failed("%v", err)}, nil
					}
					if !slices.Contains(ids, cred.ID) {
						ids = append(ids, cred.ID)
					}
				}
				patch.CredentialIDs = types.NewOptional(ids)
			}
			p, err := connection.Client.UpdateIngesterPlugin(fs.Arg(0), patch)
			if err != nil {
				return []scaffold.Result{failed("%v", pluginErr(err, fs.Arg(0), "ingester plugin"))}, nil
			}
			msg := fmt.Sprintf("%s is now offered to %s", clean(p.Kind), offeredTo(p, credentialNames()))
			if !p.Enabled() {
				msg += "\nnote: it has no version enabled, so no ingester is offered it yet"
			}
			return []scaffold.Result{ok("%s", msg)}, nil
		},
		scaffold.BasicOptions{
			Usage: "offer " + ft.MutuallyExclusive("--"+flagOfferAll, "--"+flagOfferNone, "--"+flagCredential+"="+ft.Mandatory("credential,...")) +
				" " + ft.Mandatory("kind"),
			Example: "offer --credential edge-hosts,branch ThinkstCanary",
			AddtlFlags: func() *pflag.FlagSet {
				fs := &pflag.FlagSet{}
				fs.Bool(flagOfferAll, false, "offer the plugin to every credential, including ones created later")
				fs.Bool(flagOfferNone, false, "offer the plugin to no credential")
				fs.StringSlice(flagCredential, nil, "offer the plugin only to these credentials, by ID or name")
				return fs
			},
			Requirements: adminOnly,
			ValidateArgs: func(fs *pflag.FlagSet) (string, error) {
				if inv, err := needArgs("plugin kind", true)(fs); inv != "" || err != nil {
					return inv, err
				}
				all, err := fs.GetBool(flagOfferAll)
				clilog.GetFlag(err)
				none, err := fs.GetBool(flagOfferNone)
				clilog.GetFlag(err)
				creds, err := fs.GetStringSlice(flagCredential)
				clilog.GetFlag(err)
				var given int
				for _, b := range []bool{all, none, len(creds) > 0} {
					if b {
						given++
					}
				}
				if given != 1 {
					// nothing given must not be read as "no credential", nor as "every one"
					return fmt.Sprintf("give exactly one of --%s, --%s or --%s", flagOfferAll, flagOfferNone, flagCredential), nil
				}
				return "", nil
			},
		})
}

func deletePluginVersion() action.Pair {
	return scaffold.NewBasicAction("delete-version",
		"delete a stored version of a plugin",
		"Deletes one stored version. The enabled version can't be deleted: enable another or disable the plugin first. "+
			"A plugin's last version can't be deleted either: delete the plugin.\n"+
			"A version that an ingester is still running, because it refused the version enabled since, is deleted only "+
			"with --"+flagForce+". That ingester then loses the kind and stops its runners.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			v, err := resolvePluginVersion(fs.Arg(0), fs.Arg(1))
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			force, err := fs.GetBool(flagForce)
			clilog.GetFlag(err)
			if err := connection.Client.DeleteIngesterPluginVersion(v.Digest, force); err != nil {
				msg := pluginErr(err, v.Digest, "plugin version").Error()
				if pe, ok := client.AsIngesterPluginError(err); ok && pe.Reason == types.IngesterPluginInUse && !force && !v.Enabled {
					// --force does nothing for a plugin's last version, so it isn't suggested for one
					if byKind, verr := pluginVersions(); verr == nil && len(byKind[v.Kind]) > 1 {
						msg += fmt.Sprintf(". `get %s` shows which ingesters; --%s deletes it anyway", clean(v.Kind), flagForce)
					}
				}
				return []scaffold.Result{failed("%s", msg)}, nil
			}
			return []scaffold.Result{ok("deleted %s %s (digest: %s)", clean(v.Kind), clean(v.Version), v.Digest)}, nil
		},
		scaffold.BasicOptions{
			Usage:   "delete-version " + ft.Optional("--"+flagForce) + " " + ft.Mandatory("kind") + " " + ft.Mandatory("version"),
			Example: "delete-version ThinkstCanary 1.1.0",
			AddtlFlags: func() *pflag.FlagSet {
				fs := &pflag.FlagSet{}
				fs.Bool(flagForce, false, "delete the version even if an ingester is still running it")
				return fs
			},
			Requirements: adminOnly,
			ValidateArgs: twoArgs,
		})
}

func deletePlugins() action.Pair {
	return scaffolddelete.NewDeleteAction("ingester plugin",
		func(dryrun bool, kind string, fs *pflag.FlagSet) error {
			if dryrun {
				_, err := connection.Client.GetIngesterPlugin(kind)
				return err
			}
			withRunners, err := fs.GetBool(flagWithRunners)
			clilog.GetFlag(err)
			if err = connection.Client.DeleteIngesterPlugin(kind, withRunners); err == nil {
				return nil
			}
			pe, refused := client.AsIngesterPluginError(err)
			if !refused {
				return err
			} else if pe.Reason == types.IngesterPluginInUse && !withRunners {
				return fmt.Errorf("%s. Delete or move them first, or give --%s to delete them too", clean(pe.Error), flagWithRunners)
			}
			return errors.New(clean(pe.Error))
		},
		func(scaffolddelete.DataParameters) ([]multiselectlist.SelectableItem[string], error) {
			all, err := collect(connection.Client.ListIngesterPlugins)
			if err != nil {
				return nil, pluginListErr(err, "plugins")
			}
			items := make([]multiselectlist.SelectableItem[string], len(all))
			for i, p := range all {
				state := "disabled"
				if p.Enabled() {
					state = "enabled"
				}
				items[i] = &listitem.Generic{ID_: p.Kind, Name: clean(p.Kind), SecondLine: clean(p.ID) + ", " + state}
			}
			return items, nil
		},
		scaffolddelete.Options{
			Long: "Delete one or more plugins with every stored version, by kind or selection. " +
				"Every ingester running a deleted plugin stops its runners and deletes its copy.\n" +
				"A plugin is not deleted while runners depend on it: runners whose credential has no ingester with the " +
				"kind compiled in, which could never run again. --" + flagWithRunners + " deletes those runners as well.",
			AddtlFlags: func() *pflag.FlagSet {
				fs := &pflag.FlagSet{}
				fs.Bool(flagWithRunners, false, "also delete the runners that could not run without the plugin")
				return fs
			},
			Requirements: adminOnly,
		})
}
