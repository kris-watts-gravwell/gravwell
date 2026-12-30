//go:build unix

/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package connection_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gravwell/gravwell/v4/gwcli/connection"
)

// noUmask lifts the process's umask for the test, so a file's mode is the mode it was created with.
func noUmask(t *testing.T) {
	t.Helper()
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
}

func modeOf(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// The REST log records API traffic, so only its owner may read it.
func TestRestLogIsCreatedOwnerOnly(t *testing.T) {
	noUmask(t)
	logPath := filepath.Join(t.TempDir(), "rest.log")
	if err := connection.Initialize("localhost:0", false, true, logPath); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, logPath); got != 0600 {
		t.Fatalf("a new REST log has mode %o, want 600", got)
	}
}

// A log written by an earlier gwcli is group-readable. Starting gwcli restricts it and its rotated copies,
// and touches nothing else in the directory.
func TestExistingRestLogIsRestricted(t *testing.T) {
	noUmask(t)
	dir := t.TempDir()
	write := func(name string, mode fs.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("earlier\n"), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	logPath := write("rest.log", 0664)
	rotated := []string{
		write("rest.1.log", 0664),
		write("rest.2.log.gz", 0640),
		write("rest.10.log.gz", 0666),
	}
	others := map[string]fs.FileMode{
		write("rest.log.bak", 0644):      0644, // not a name the rotator gives
		write("rest.1.log.txt", 0644):    0644,
		write("rest.one.log", 0644):      0644,
		write("restx.1.log", 0644):       0644, // another log's copy
		write("dev.1.log", 0644):         0644,
		write("xrest.1.log.gz", 0644):    0644,
		filepath.Join(dir, "rest.3.log"): 0755, // a directory, not a copy
	}
	if err := os.Mkdir(filepath.Join(dir, "rest.3.log"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := connection.Initialize("localhost:0", false, true, logPath); err != nil {
		t.Fatal(err)
	}

	for _, p := range append(rotated, logPath) {
		if got := modeOf(t, p); got != 0600 {
			t.Errorf("%s has mode %o, want 600", filepath.Base(p), got)
		}
	}
	for p, want := range others {
		if got := modeOf(t, p); got != want {
			t.Errorf("%s is not a REST log and its mode changed from %o to %o", filepath.Base(p), want, got)
		}
	}
	// the earlier log's contents are kept
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "earlier\n") {
		t.Fatalf("the existing log was not kept: %q", b)
	}
}

// A log named without a directory is looked for, with its copies, in the working directory.
func TestRestLogInWorkingDirectory(t *testing.T) {
	noUmask(t)
	t.Chdir(t.TempDir())
	if err := os.WriteFile("rest.1.log.gz", []byte("earlier\n"), 0664); err != nil {
		t.Fatal(err)
	}
	if err := connection.Initialize("localhost:0", false, true, "rest.log"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"rest.log", "rest.1.log.gz"} {
		if got := modeOf(t, p); got != 0600 {
			t.Errorf("%s has mode %o, want 600", p, got)
		}
	}
}
