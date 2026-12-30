/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package sdk holds what a JavaScript plugin author is handed: the prelude that runs
// inside the engine ahead of every plugin and builds the gw object, and the TypeScript
// declarations that describe it.
package sdk

import _ "embed" // for the prelude and the declarations

// APIVersion is the version of the JavaScript API the prelude implements.  A manifest
// names the version it was written against and a host refuses one it does not offer.
const APIVersion = 1

// Prelude is the JavaScript that is evaluated in every instance before the plugin is.
//
//go:embed prelude.js
var Prelude string

// Declarations is gravwell.d.ts, the TypeScript description of the API.
//
//go:embed gravwell.d.ts
var Declarations string
