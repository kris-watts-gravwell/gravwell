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

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/bubbles/multiselectlist"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	"github.com/gravwell/gravwell/v4/gwcli/internal/listitem"
	"github.com/gravwell/gravwell/v4/gwcli/stylesheet"
	ft "github.com/gravwell/gravwell/v4/gwcli/stylesheet/flagtext"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffoldcreate"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffolddelete"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffoldlist"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// credentialFilePerm keeps a credential file, which holds a private key, to its owner.
const credentialFilePerm os.FileMode = 0600

const credentialFileHelp = "The file holds the credential's private key, its certificate and the ingester CA's certificate. " +
	"It is written readable only by you, and an existing file is never overwritten. " +
	"Gravwell doesn't keep the private key: a lost file is replaced by regenerating the credential. " +
	"Copy the file to each ingester host that should use the credential and restart the ingester there."

func newCredentialsNav() *cobra.Command {
	const (
		use   string = "credentials"
		short string = "manage the credentials ingesters connect with"
		long  string = "An ingester credential is a key and a certificate signed by the ingester CA. " +
			"Any number of ingesters can share one. It is also the access boundary: an ingester receives only the " +
			"runners bound to the credential it connected with, so ingesters that mustn't see each other's runners " +
			"need their own credentials. A credential doesn't expire.\n" +
			"Where a command takes a credential, give its ID or its name."
	)
	return newNav(use, short, long, []string{"credential", "creds", "cred"},
		listCredentials(),
		getCredentials(),
		createCredential(),
		renameCredential(),
		regenerateCredential(),
		revokeCredentials(),
		deleteCredentials(),
	)
}

func listCredentials() action.Pair {
	return scaffoldlist.NewListAction(
		"list ingester credentials",
		"Lists the ingester credentials, revoked or not. A blank RevokedAt means the credential isn't revoked.",
		types.IngesterCredential{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]types.IngesterCredential, error) {
			return scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListIngesterCredentials)
		},
		nil,
		scaffoldlist.Options{
			CommonOptions:     scaffold.CommonOptions{Requirements: adminOnly},
			DefaultColumns:    []string{"ID", "Name", "IssuedAt", "RevokedAt", "Fingerprint"},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no ingester credentials exist; create one with `ingesters credentials create`",
		})
}

func fetchCredentials(args []string) ([]types.IngesterCredential, error) {
	out := make([]types.IngesterCredential, len(args))
	for i, arg := range args {
		ic, err := resolveCredential(arg)
		if err != nil {
			return nil, err
		}
		out[i] = ic
	}
	return out, nil
}

func getCredentials() action.Pair {
	return scaffoldlist.NewListAction(
		"get credential details",
		"Shows the given credentials, by ID or name. The key is never shown: it exists only in the file written "+
			"when the credential was created or last regenerated.",
		types.IngesterCredential{},
		func(fs *pflag.FlagSet, _ scaffoldlist.DataParameters) ([]types.IngesterCredential, error) {
			return fetchCredentials(fs.Args())
		},
		nil,
		scaffoldlist.Options{
			CommonOptions: scaffold.CommonOptions{
				Use:          "get",
				Example:      "get edge-hosts",
				Requirements: adminOnly,
			},
			Pretty: func(fs *pflag.FlagSet, _ []string, _ map[string]string, _ scaffoldlist.DataParameters) (string, error) {
				creds, err := fetchCredentials(fs.Args())
				if err != nil {
					return "", err
				}
				var sb strings.Builder
				for _, ic := range creds {
					sb.WriteString(prettyCredential(ic))
					sb.WriteString("\n")
				}
				return strings.TrimRight(sb.String(), "\n"), nil
			},
			ValidateArgs:      getArgs("credential IDs or names"),
			QueryOptionsFlags: scaffold.QOOmit{Everything: true},
		})
}

func prettyCredential(ic types.IngesterCredential) string {
	state := stylesheet.Cur.SecondaryText.Render("active")
	if ic.Revoked() {
		state = stylesheet.Cur.ErrorText.Render("REVOKED") + " at " + fmtTime(ic.RevokedAt, "")
	}
	return box(ic.Name, prettyWidth, section{
		StylizedTitle: "Credential",
		Contents: fields(12,
			"ID", ic.ID,
			"Name", clean(ic.Name),
			"State", state,
			"Created", fmtTime(ic.CreatedAt, "unknown"),
			"Issued", fmtTime(ic.IssuedAt, "unknown"),
			"Fingerprint", ic.Fingerprint,
		),
	})
}

// fileNameFor derives a file name from a credential's name, keeping only characters that are safe in one.
// A name can hold anything, including path separators, and the file must land in the working directory.
func fileNameFor(name string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		case r == '.':
			return r
		}
		return '_'
	}, name)
	if safe = strings.TrimLeft(safe, "."); safe == "" {
		safe = "ingester-credential"
	}
	return safe + ".pem"
}

// saveCredential obtains a credential file from Gravwell and writes it to path.
//
// The file is created before Gravwell is asked for anything. Generating is one-shot: the key is returned once
// and, for a regeneration, the old file stops working at once. So a path that can't be written must be found
// out first, not after the only copy of the new key has arrived.
func saveCredential(path string, generate func() (types.IngesterCredentialWithSecret, error)) (types.IngesterCredentialWithSecret, error) {
	f, err := newFile(path, credentialFilePerm)
	if err != nil {
		return types.IngesterCredentialWithSecret{}, err
	}
	discard := func() {
		f.Close()
		if rmErr := os.Remove(path); rmErr != nil {
			clilog.Writer.Warnf("failed to remove the empty file %s: %v", path, rmErr)
		}
	}
	ic, err := generate()
	if err != nil {
		discard()
		return ic, err
	}
	// An answer with no file in it must not pass for a credential: the file would be empty, and for a
	// regeneration the old one has already stopped working.
	if strings.TrimSpace(ic.Value) == "" {
		discard()
		return ic, fmt.Errorf("Gravwell answered for ingester credential %s (ID: %s) without its file, so nothing was written to %s. "+
			"The credential now has a key that no file holds; regenerate it to get one", clean(ic.Name), ic.ID, path)
	}
	_, err = f.WriteString(ic.Value)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	ic.Value = "" // written or lost; either way it has no further use here
	if err != nil {
		return ic, fmt.Errorf("the credential was generated, but its file could not be written to %s: %w. "+
			"The key is lost; regenerate the credential to get a new file", path, err)
	}
	return ic, nil
}

func describeSaved(verb string, ic types.IngesterCredentialWithSecret, path string) string {
	return fmt.Sprintf("%s ingester credential %s (ID: %s)\nfingerprint: %s\ncredential file written to %s",
		verb, clean(ic.Name), ic.ID, ic.Fingerprint, path)
}

func createCredential() action.Pair {
	fields := map[string]scaffoldcreate.Field{
		"name": scaffoldcreate.FieldName("ingester credential"),
		"path": {
			Title:    "Path",
			Required: false,
			Flag: scaffoldcreate.FlagConfig{
				Name: ft.Path.Name(),
				Usage: "file to write the credential to. Defaults to the credential's name with .pem, in the working directory. " +
					"An existing file is never overwritten",
			},
			Order:    80,
			Provider: &scaffoldcreate.PathProvider{},
		},
	}
	return scaffoldcreate.NewCreateAction("ingester credential", fields,
		func(cfg map[string]scaffoldcreate.Field, _ *pflag.FlagSet) (any, string, error) {
			name := strings.TrimSpace(cfg["name"].Provider.Get())
			if name == "" {
				return nil, "a name is required", nil
			}
			path := strings.TrimSpace(cfg["path"].Provider.Get())
			if path == "" {
				path = fileNameFor(name)
			}
			ic, err := saveCredential(path, func() (types.IngesterCredentialWithSecret, error) {
				return connection.Client.CreateIngesterCredential(name)
			})
			if err != nil {
				return nil, "", err
			}
			return describeSaved("created", ic, path), "", nil
		},
		scaffoldcreate.Options{
			CommonOptions: scaffold.CommonOptions{
				Long:         "Create a named ingester credential and write its file. " + credentialFileHelp,
				Example:      "create --name edge-hosts --path /secure/edge-hosts.pem",
				Requirements: adminOnly,
			},
			IDIsSuccessMessage: true,
		})
}

func renameCredential() action.Pair {
	return scaffold.NewBasicAction("rename",
		"rename an ingester credential",
		"Gives a credential a new name. Its ID, its file and the runners bound to it don't change.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			name, err := fs.GetString(ft.Name.Name())
			clilog.GetFlag(err)
			ic, err := resolveCredential(fs.Arg(0))
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			updated, err := connection.Client.UpdateIngesterCredential(ic.ID,
				types.IngesterCredentialPatch{Name: types.NewOptional(strings.TrimSpace(name))})
			if err != nil {
				return []scaffold.Result{failed("%s", apiErr(err, ic.ID, "ingester credential"))}, nil
			}
			return []scaffold.Result{ok("renamed ingester credential %s to %s (ID: %s)", clean(ic.Name), clean(updated.Name), ic.ID)}, nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage:   "rename --" + ft.Name.Name() + "=" + ft.Mandatory("new name") + " " + ft.Mandatory("credential"),
				Example: "rename --name branch-offices edge-hosts",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.StringP(ft.Name.Name(), ft.Name.Shorthand(), "", "the credential's new name")
					return fs
				},
				Requirements: adminOnly,
			},
			ValidateArgs: func(fs *pflag.FlagSet) (string, error) {
				if inv, err := needArgs("credential ID or name", true)(fs); inv != "" || err != nil {
					return inv, err
				}
				if name, err := fs.GetString(ft.Name.Name()); err != nil {
					return "", err
				} else if strings.TrimSpace(name) == "" {
					return "--" + ft.Name.Name() + " is required", nil
				}
				return "", nil
			},
		})
}

func regenerateCredential() action.Pair {
	return scaffold.NewBasicAction("regenerate",
		"generate a new key and file for a credential",
		"Generates a new key and certificate for a credential and writes its new file.\n"+
			"The old file stops working at once and every ingester using it is disconnected: each of those hosts "+
			"needs the new file and a restart of its ingester. Ingesters keep running the configurations they "+
			"already have while they are cut off.\n"+
			"Regenerating also clears a revocation, which is how a revoked credential is brought back. "+
			"The credential keeps its ID, its name and the runners bound to it.\n"+
			credentialFileHelp,
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			path, err := fs.GetString(ft.Path.Name())
			clilog.GetFlag(err)
			// resolving first means a mistyped credential costs nothing, and gives the name for the default path
			ic, err := resolveCredential(fs.Arg(0))
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			if path = strings.TrimSpace(path); path == "" {
				path = fileNameFor(ic.Name)
			}
			fresh, err := saveCredential(path, func() (types.IngesterCredentialWithSecret, error) {
				got, err := connection.Client.RegenerateIngesterCredential(ic.ID)
				if err != nil {
					err = errors.New(apiErr(err, ic.ID, "ingester credential"))
				}
				return got, err
			})
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			return []scaffold.Result{
				ok("%s", describeSaved("regenerated", fresh, path)),
				ok("the old file no longer works: install the new one on each host and restart its ingester"),
			}, nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage:   "regenerate " + ft.Optional("--"+ft.Path.Name()+"=file") + " " + ft.Mandatory("credential"),
				Example: "regenerate --path /secure/edge-hosts.pem edge-hosts",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.String(ft.Path.Name(), "", "file to write the new credential to. "+
						"Defaults to the credential's name with .pem, in the working directory. "+
						"An existing file is never overwritten")
					return fs
				},
				Requirements: adminOnly,
			},
			ValidateArgs: needArgs("credential ID or name", true),
		})
}

func revokeCredentials() action.Pair {
	return scaffold.NewBasicAction("revoke",
		"revoke ingester credentials",
		"Withdraws each given credential: no ingester can connect with it, and every ingester using it is "+
			"disconnected, until it is regenerated. The credential, the runners bound to it and what ingesters "+
			"registered under it are all kept.\n"+
			"Revoking stops delivery, not what an ingester already runs: to stop a host running its "+
			"configurations, stop the ingester on that host.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			return each(fs, func(arg string) scaffold.Result {
				ic, err := resolveCredential(arg)
				if err != nil {
					return failed("%v", err)
				}
				if err := connection.Client.RevokeIngesterCredential(ic.ID); err != nil {
					return failed("%s", apiErr(err, ic.ID, "ingester credential"))
				}
				return ok("revoked ingester credential %s (ID: %s)", clean(ic.Name), ic.ID)
			}), nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage:        "revoke " + ft.VariadicArgs("credential", true),
				Example:      "revoke edge-hosts",
				Requirements: adminOnly,
			},
			ValidateArgs: needArgs("credential ID or name", false),
		})
}

func deleteCredentials() action.Pair {
	return scaffolddelete.NewDeleteAction("ingester credential",
		func(dryrun bool, id string, _ *pflag.FlagSet) error {
			if dryrun {
				_, err := connection.Client.GetIngesterCredential(id)
				return err
			}
			return connection.Client.DeleteIngesterCredential(id)
		},
		func(scaffolddelete.DataParameters) ([]multiselectlist.SelectableItem[string], error) {
			all, err := collect(connection.Client.ListIngesterCredentials)
			if err != nil {
				return nil, err
			}
			items := make([]multiselectlist.SelectableItem[string], len(all))
			for i, ic := range all {
				second := "issued " + fmtTime(ic.IssuedAt, "unknown")
				if ic.Revoked() {
					second = "revoked " + fmtTime(ic.RevokedAt, "")
				}
				items[i] = &listitem.Generic{ID_: ic.ID, Name: clean(ic.Name), SecondLine: second}
			}
			return items, nil
		},
		scaffolddelete.Options{
			CommonOptions: scaffold.CommonOptions{
				Long: "Delete one or more ingester credentials, by ID or selection. " +
					"Deleting withdraws the credential, disconnects every ingester using it and removes what ingesters " +
					"registered under it. A credential that a runner is bound to can't be deleted: bind those " +
					"runners to another credential, or delete them, first.",
				Requirements: adminOnly,
			},
		})
}

func showCA() action.Pair {
	const outFlag = "output"
	return scaffold.NewBasicAction("ca",
		"show the ingester certificate authority",
		"Shows the certificate authority that signs every ingester credential: its algorithm, its fingerprint and its "+
			"certificate. The same certificate ends every credential file. The CA's key is never returned.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			path, err := fs.GetString(outFlag)
			clilog.GetFlag(err)
			ca, err := connection.Client.GetIngesterCA()
			if err != nil {
				return []scaffold.Result{failed("failed to get the ingester CA: %v", err)}, nil
			}
			summary := fields(12, "Algorithm", clean(ca.Algorithm), "Fingerprint", clean(ca.Fingerprint))
			if path = strings.TrimSpace(path); path == "" {
				return []scaffold.Result{ok("%s\n%s", summary, strings.TrimRight(ca.Certificate, "\n"))}, nil
			}
			f, err := newFile(path, 0644)
			if err != nil {
				return []scaffold.Result{failed("%v", err)}, nil
			}
			_, err = f.WriteString(ca.Certificate)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return []scaffold.Result{failed("failed to write %s: %v", path, err)}, nil
			}
			return []scaffold.Result{ok("%s\ncertificate written to %s", summary, path)}, nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage: "ca " + ft.Optional("--"+outFlag+"=file"),
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.StringP(outFlag, "o", "", "file to write the CA certificate to, as PEM. An existing file is never overwritten")
					return fs
				},
				Requirements: adminOnly,
			},
		})
}
