/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

/*
Package ingesters holds the actions for dynamic ingester configuration:
the ingesters that connect for it, the credentials they connect with, the kinds they register,
their pools, and the runners (saved configurations) Gravwell hands them.

Every action is admin-only, as every route under it is.

The statistics that indexers keep about ingesters are elsewhere, under `systems ingesters`.
*/
package ingesters

import (
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/internal/annotations"
	"github.com/gravwell/gravwell/v4/gwcli/utilities/treeutils"
	"github.com/spf13/cobra"
)

// adminOnly is the requirement of every action here.
var adminOnly = annotations.Requirements{UserIsAdmin: true}

// NewNav returns the nav for dynamic ingester configuration.
func NewNav() *cobra.Command {
	const (
		use   string = "ingesters"
		short string = "manage dynamically configured ingesters"
		long  string = "Manage the ingesters that take their configuration from Gravwell: the ingesters themselves, " +
			"the credentials they connect with, the kinds of configuration they offer, the plugins they are sent, their pools, " +
			"and the runners (saved configurations) they are given.\n" +
			"For ingest statistics, see `systems ingesters`."
	)
	return treeutils.GenerateNav(use, short, long,
		[]*cobra.Command{
			newCredentialsNav(),
			newKindsNav(),
			newPluginsNav(),
			newPoolsNav(),
			newRunnersNav(),
		},
		[]action.Pair{
			listIngesters(),
			getIngesters(),
			forgetIngesters(),
			deleteIngesters(),
			listClasses(),
			showCA(),
		},
		treeutils.NodeOptions{CommandAliases: []string{"ingester"}, Requirements: adminOnly},
	)
}

// newNav builds one of the navs under `ingesters`.
func newNav(use, short, long string, aliases []string, actions ...action.Pair) *cobra.Command {
	return treeutils.GenerateNav(use, short, long, nil, actions,
		treeutils.NodeOptions{CommandAliases: aliases, Requirements: adminOnly})
}
