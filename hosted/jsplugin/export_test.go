/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import "context"

// NewHostWithoutDeadlines builds a host whose engine does not enforce deadlines, so that
// benchmarks can measure what enforcement costs.  It exists in test builds only.
func NewHostWithoutDeadlines(ctx context.Context, opts HostOptions) (*Host, error) {
	opts.unsafeNoDeadline = true
	return NewHost(ctx, opts)
}
