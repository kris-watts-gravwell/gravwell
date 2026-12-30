package connection

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gravwell/gravwell/v4/client/objlog"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/ingest/log/rotate"
)

const (
	mb                = 1024 * 1024
	maxLogSize  int64 = 100 * mb
	maxLogCount uint  = 3

	// restLogPerm is the mode of the REST log and its rotated copies.
	// The log records API traffic, so only its owner may read it.
	restLogPerm os.FileMode = 0600
)

// restRotator is an adaptor between rotate.FileRotator and objlog.Objlog.
// It allows the rest log to take advantage of log rotation.
type restRotator struct {
	*rotate.FileRotator
}

// fit to the interface
var _ objlog.ObjLog = restRotator{}

// newRestRotator creates an adaptor between rotate.FileRotator and objlog.Objlog.
// It allows the rest log to take advantage of log rotation.
//
// The log and its rotated copies are created with restLogPerm.
// A log that already exists is brought to that mode too, and so are its rotated copies.
func newRestRotator(path string) (restRotator, error) {
	olw := restRotator{}
	var err error
	olw.FileRotator, err = rotate.OpenEx(path, restLogPerm, maxLogSize, maxLogCount, true)
	if err != nil {
		return olw, err
	}
	// the mode given to OpenEx only counts when it creates the file
	if err := os.Chmod(path, restLogPerm); err != nil {
		olw.Close()
		return restRotator{}, fmt.Errorf("failed to restrict the REST log to its owner: %w", err)
	}
	for _, old := range rotatedCopies(path) {
		// an old copy we can't restrict is no reason to refuse to start
		if err := os.Chmod(old, restLogPerm); err != nil && clilog.Writer != nil {
			clilog.Writer.Warnf("failed to restrict rotated REST log %v to its owner: %v", old, err)
		}
	}

	return olw, nil
}

// rotatedCopies returns the rotated copies of the log at path that are on disk.
// rotate.FileRotator names them NAME.N.EXT, with .gz added when it compresses them.
func rotatedCopies(path string) (copies []string) {
	dir, file := filepath.Split(filepath.Clean(path))
	ext := filepath.Ext(file)
	rotated, err := regexp.Compile(`^` + regexp.QuoteMeta(strings.TrimSuffix(file, ext)) + `\.[0-9]+` + regexp.QuoteMeta(ext) + `(\.gz)?$`)
	if err != nil {
		return nil
	}
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.Type().IsRegular() && rotated.MatchString(e.Name()) {
			copies = append(copies, filepath.Join(dir, e.Name()))
		}
	}
	return copies
}

// Log replicates the output of the JSONObjLogger and passes it to the FileRotator.
func (olw restRotator) Log(id, method string, obj any) error {
	if olw.FileRotator == nil {
		return errors.New("FileRotator not initialized")
	}
	b, err := json.MarshalIndent(obj, "", "\t")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(olw, "%s %s:\n%s\n", id, method, b)
	return err
}
