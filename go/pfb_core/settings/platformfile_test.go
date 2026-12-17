package settings

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A platform's file that Core could write stays as the platform wrote it (#4752), also when a load sanitises a value of it,
// which over Core's own file is written back.
func TestALoadNeverWritesAPlatformsFileItCouldWrite(t *testing.T) {
	document := `{"format":1,"revision":3,"projections":{"feeds/ipv4":{"values":{"groups":[{"name":"a b"}]}}}}`
	for _, tc := range []struct {
		name     string
		backend  func(dir string) Backend
		revision uint64
	}{
		{"Core's own file", func(dir string) Backend { return NewFileBackend(dir) }, 4},
		{"the platform's file", func(dir string) Backend { return &PlatformFile{Path: filepath.Join(dir, storeFile)} }, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, storeFile), []byte(document), 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := Load(tc.backend(dir), Production())
			if err != nil {
				t.Fatal(err)
			}
			snap := get(t, st)
			group := projection(t, snap, "feeds/ipv4").Value["groups"].([]any)[0].(map[string]any)
			if snap.Revision != tc.revision || group["name"] != "ab" {
				t.Errorf("loaded revision %d with group %v, want revision %d with ab", snap.Revision, group["name"], tc.revision)
			}
			if kept := string(storeBytes(t, dir)) == document; kept != (tc.revision == 3) {
				t.Errorf("the file is as it was: %t, want %t", kept, tc.revision == 3)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Errorf("the folder holds %v, %v; want the file alone", entries, err)
			}
		})
	}
}

func TestAPlatformFileRefusesAWrite(t *testing.T) {
	revision, err := (&PlatformFile{Path: filepath.Join(t.TempDir(), "settings")}).Write(t.Context(), 0, nil, nil)
	var c *ConflictError
	if revision != 0 || !errors.As(err, &c) {
		t.Errorf("Write = %d, %v; want 0 and a *ConflictError", revision, err)
	}
}
