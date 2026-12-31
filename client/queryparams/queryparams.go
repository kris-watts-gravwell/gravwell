// Package queryparams manages data we transmit via query parameters.
package queryparams

// parameter keys
const (
	IncludeDeleted string = "include_deleted" // bool: include soft-deleted items in result(s)
	Purge          string = "purge"           // bool: hard delete instead of tombstoning
	Bytes          string = "bytes"           // uint64: # of bytes to preview
	// ExpectedVersion makes a table row delete conditional on the row's
	// current version (int64).
	ExpectedVersion string = "expected_version"
	// All requests items owned by every user, not just the caller.
	// Only effective for admins.
	//
	// List endpoints use QueryOptions.All instead.
	All string = "all"
	// AllVersions includes every version of each kit, even those that have been superseded.
	// Used by /api/list/remote-kits.
	AllVersions string = "all_versions"
	// DeleteRunners also deletes the runners that depend on an ingester plugin being deleted (bool).
	// Used by DELETE /api/ingester-plugins/{kind}.
	DeleteRunners string = "delete_runners"
	// Force deletes an ingester plugin version even though an ingester is still running it (bool).
	// Used by DELETE /api/ingester-plugin-versions/{digest}.
	Force string = "force"
	// Tag is the tag whose auto-extractor to resolve (string).
	// Used by /api/resolve/auto-extractor.
	Tag string = "tag"
)
