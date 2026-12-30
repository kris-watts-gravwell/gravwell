/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
	ft "github.com/gravwell/gravwell/v4/gwcli/stylesheet/flagtext"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/scaffold/scaffoldlist"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func newPoolsNav() *cobra.Command {
	const (
		use   string = "pools"
		short string = "manage ingester pools"
		long  string = "A pool is a named group of ingesters that an operator chooses. " +
			"A runner assigned to a pool reaches only that pool's members. " +
			"A pool exists while at least one ingester is in it."
	)
	return newNav(use, short, long, []string{"pool"}, listPools(), setPools())
}

func listPools() action.Pair {
	return scaffoldlist.NewListAction(
		"list ingester pools",
		"Lists the pools that have at least one member. A runner assigned to a pool that isn't listed here "+
			"is delivered to no ingester.",
		types.IngesterPool{},
		func(_ *pflag.FlagSet, params scaffoldlist.DataParameters) ([]types.IngesterPool, error) {
			all, err := scaffold.CollectToLimit(params.QueryOptions, connection.Client.ListIngesterPools)
			for i := range all {
				all[i].Name = clean(all[i].Name)
			}
			return all, err
		},
		nil,
		scaffoldlist.Options{
			CommonOptions:     scaffold.CommonOptions{Requirements: adminOnly},
			QueryOptionsFlags: limitOnly,
			EmptyMessage:      "no ingester is in a pool",
		})
}

// poolArgs splits the arguments of `pools set` into the ingester and its pools.
// Pools may be given as separate arguments, comma-separated, or both.
func poolArgs(args []string) (id string, pools []string) {
	pools = []string{}
	if len(args) == 0 {
		return "", pools
	}
	for _, arg := range args[1:] {
		for p := range strings.SplitSeq(arg, ",") {
			if p = strings.TrimSpace(p); p != "" {
				pools = append(pools, p)
			}
		}
	}
	return args[0], pools
}

func setPools() action.Pair {
	const clearFlag = "clear"
	return scaffold.NewBasicAction("set",
		"set the pools an ingester belongs to",
		"Replaces the pools one ingester belongs to with the pools given: the ingester is taken out of any pool "+
			"that isn't given. Use --"+clearFlag+" to take it out of every pool.\n"+
			"The UUID doesn't have to belong to an ingester that has connected, so an ingester can be given its "+
			"pools before it first runs. Changing pools can move a singleton runner onto or off the ingester.",
		func(fs *pflag.FlagSet) ([]scaffold.Result, tea.Cmd) {
			id, pools := poolArgs(fs.Args())
			stored, err := connection.Client.SetDynamicIngesterPools(id, pools)
			if err != nil {
				return []scaffold.Result{failed("%s", apiErr(err, id, "dynamic ingester"))}, nil
			}
			if len(stored) == 0 {
				return []scaffold.Result{ok("ingester %s is now in no pools", id)}, nil
			}
			return []scaffold.Result{ok("ingester %s is now in pools: %s", id, strings.Join(cleanAll(stored), ", "))}, nil
		},
		scaffold.BasicOptions{
			CommonOptions: scaffold.CommonOptions{
				Usage:   "set " + ft.Mandatory("UUID") + " " + ft.MutuallyExclusive(ft.VariadicArgs("pool", true), "--"+clearFlag),
				Example: "set 5f1d9e4c-2b1a-4c1e-9d3e-7a2b8c9d0e1f east edge",
				AddtlFlags: func() *pflag.FlagSet {
					fs := &pflag.FlagSet{}
					fs.Bool(clearFlag, false, "take the ingester out of every pool")
					return fs
				},
				Requirements: adminOnly,
			},
			ValidateArgs: func(fs *pflag.FlagSet) (string, error) {
				clear, err := fs.GetBool(clearFlag)
				clilog.GetFlag(err)
				id, pools := poolArgs(fs.Args())
				switch {
				case id == "":
					return "an ingester UUID is required", nil
				case clear && len(pools) > 0:
					return "give pools or --" + clearFlag + ", not both", nil
				case !clear && len(pools) == 0:
					// an empty list would silently take the ingester out of every pool
					return "give at least one pool, or --" + clearFlag + " to take the ingester out of every pool", nil
				}
				return "", nil
			},
		})
}
