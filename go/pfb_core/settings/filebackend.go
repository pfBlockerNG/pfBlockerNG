package settings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// storeFile, in the state directory, holds a FileBackend's whole configuration. A write goes to storeFile+".tmp", is synced
// and renamed over storeFile, so a crash leaves the previous document whole; a leftover .tmp is ignored and overwritten by
// the next write.
const storeFile = "settings.json"

// beforeRename runs between writing the new document and renaming it into place: a test kills the process there.
var beforeRename func()

// syncDir syncs the state directory after the rename (a test makes it fail).
var syncDir = (*os.File).Sync

// FileBackend keeps the configuration in the state directory dir, for a Core that has no other store. The directory is the
// caller's alone (Core holds core.lock on it): no other writer changes the file between two calls.
type FileBackend struct {
	dir      string
	revision uint64 // of the document last read or written; 0 while there is none
}

func NewFileBackend(dir string) *FileBackend { return &FileBackend{dir: dir} }

type projectionDoc struct {
	Values map[string]any `json:"values"`
}

// document is storeFile's content; absent until the first write. A generation is not stored: the Store derives it.
type document struct {
	Format      int                      `json:"format"`
	Revision    uint64                   `json:"revision"`
	Projections map[string]projectionDoc `json:"projections"`
}

// Read returns the stored document; no file is an uninitialized backend, a file that does not read whole is an error, never
// an uninitialized one.
func (f *FileBackend) Read(_ context.Context) (Stored, error) {
	stored, err := readFile(filepath.Join(f.dir, storeFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Stored{}, err
	}
	if stored.FileToken != "" {
		return Stored{}, fmt.Errorf("%s: a token of a waiting change: only a platform's file holds one", storeFile)
	}
	f.revision = stored.Revision
	return stored, nil
}

// PlatformFile is the settings file at Path, which the platform owns and writes (#4752): Core only reads it. Its document is
// storeFile's, at the revision the platform gives it, with the token of a change that waits for an apply (#5713). A missing file is an error: the platform has settings, Core cannot see them.
type PlatformFile struct{ Path string }

func (f *PlatformFile) Read(_ context.Context) (Stored, error) { return readFile(f.Path) }

// Write refuses: a load keeps the values it sanitised, and Initialize and Save refuse before they validate (refuseWrite).
func (f *PlatformFile) Write(context.Context, uint64, map[string]map[string]any, Renamed) (uint64, error) {
	return 0, errPlatformOwns
}

var errPlatformOwns = &ConflictError{Message: "the platform owns the settings: Core reads them from its file and does not change them"}

// readFile reads the document in path whole.
func readFile(path string) (Stored, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Stored{}, err
	}
	name := filepath.Base(path)
	var stored struct {
		Format      int             `json:"format"`
		Revision    uint64          `json:"revision"`
		FileToken   json.RawMessage `json:"pendingToken"`
		Projections map[string]struct {
			Generation json.RawMessage            `json:"generation"` // an older Core stored it; it is derived now, so ignored
			Values     map[string]json.RawMessage `json:"values"`
		} `json:"projections"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stored); err != nil {
		return Stored{}, fmt.Errorf("%s: %w", name, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Stored{}, fmt.Errorf("%s: data after its document", name)
	}
	if stored.Format != 1 || stored.Revision == 0 {
		return Stored{}, fmt.Errorf("%s: format %d, revision %d: not a store this Core reads", name, stored.Format, stored.Revision)
	}
	projections := make(map[string]map[string]json.RawMessage, len(stored.Projections))
	for id, p := range stored.Projections {
		projections[id] = p.Values
	}
	token, fault := fileToken(stored.FileToken)
	return Stored{Initialized: true, Revision: stored.Revision, Projections: projections, FileToken: token, TokenFault: fault}, nil
}

var validFileToken = regexp.MustCompile(`^[\x21-\x7e]{1,64}$`)

// fileToken is the token raw holds ("": none). One outside the rule still marks a change, as #4263 has it: it reads as a mark
// derived from its bytes, the same at every read, with the fault to report.
func fileToken(raw json.RawMessage) (token, fault string) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", ""
	}
	if json.Unmarshal(raw, &token) == nil && validFileToken.MatchString(token) {
		return token, ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)),
		"the settings file's pendingToken is not 1 to 64 printable ASCII characters without spaces: its change waits for an apply all the same"
}

// Write stores values as revision expected+1 when the file is at expected (0: there is none): the new file whole and synced,
// then renamed over the old one, then the directory synced. From the rename on, the new revision is the store, so it is
// returned even when the directory sync then fails.
func (f *FileBackend) Write(_ context.Context, expected uint64, values map[string]map[string]any, _ Renamed) (uint64, error) {
	if expected != f.revision {
		return 0, &ConflictError{Message: fmt.Sprintf("%s is at revision %d, not %d", storeFile, f.revision, expected)}
	}
	doc := document{Format: 1, Revision: expected + 1, Projections: make(map[string]projectionDoc, len(values))}
	for id, v := range values {
		doc.Projections[id] = projectionDoc{Values: v}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return 0, err
	}
	path := filepath.Join(f.dir, storeFile)
	tmp, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if beforeRename != nil {
		beforeRename()
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return 0, err
	}
	f.revision = doc.Revision
	d, err := os.Open(f.dir)
	if err != nil {
		return doc.Revision, err
	}
	defer d.Close()
	return doc.Revision, syncDir(d)
}
