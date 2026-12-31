/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package bundle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ReadDir reads a plugin from its author's directory, where its files have the names they
// have in an archive.  The signature is optional.  Nothing else in the directory is looked
// at, and nothing about the plugin is checked, see Package.Check.
func ReadDir(dir string) (p Package, err error) {
	for _, f := range []struct {
		name string
		body *[]byte
	}{{ManifestName, &p.Manifest}, {SourceName, &p.Source}, {LicenseName, &p.License}, {IconName, &p.Icon}, {SignatureName, &p.Signature}} {
		if *f.body, err = readPlain(dir, f.name); f.name == SignatureName && errors.Is(err, os.ErrNotExist) {
			*f.body, err = nil, nil
		} else if err != nil {
			return Package{}, err
		}
	}
	return p, nil
}

// readPlain reads one of a plugin's files, which has to be a plain file in the plugin's
// own directory: not a link to somewhere else and not a directory.
func readPlain(dir, name string) ([]byte, error) {
	pth := filepath.Join(dir, name)
	fi, err := os.Lstat(pth)
	if err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", pth)
	}
	return os.ReadFile(pth)
}
