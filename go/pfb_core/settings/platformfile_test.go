package settings

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// Issue #5713: the platform's file may carry the token of a change that waits for an apply, 1 to 64 printable ASCII
// characters. One outside the rule is not refused and does not lose the change (as #4263): it reads as a mark of its own, the
// same at every read, and the load reports it.
func TestAPlatformsFileCarriesTheTokenOfAWaitingChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), storeFile)
	place := func(member string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"format":1,"revision":3,"projections":{}`+member+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	place("")
	st, err := Load(&PlatformFile{Path: path}, Production())
	if err != nil {
		t.Fatal(err)
	}
	read := func(member string) (string, []string) {
		t.Helper()
		place(member)
		if _, err := st.Reload(context.Background()); err != nil {
			t.Fatalf("%.80s: the read failed: %v", member, err)
		}
		return st.FileToken(), st.faults
	}
	longest := strings.Repeat("~", 64)
	for member, want := range map[string]string{"": "", `,"pendingToken":null`: "", `,"pendingToken":"!"`: "!",
		`,"pendingToken":"` + longest + `"`: longest} {
		if got, faults := read(member); got != want || len(faults) != 0 {
			t.Errorf("%s: token %q, faults %q; want %q and none", member, got, faults, want)
		}
	}
	marks := map[string]string{}
	for _, raw := range []string{`""`, `"a b"`, `"` + longest + `~"`, `"t\u00f6k"`, `"a\u0001"`, `7`, `{"a":1}`} {
		mark, faults := read(`,"pendingToken":` + raw)
		if mark == "" || len(mark) > 64 || marks[mark] != "" {
			t.Errorf("%s reads as the mark %q (%q has it too), want one of its own of 1 to 64 characters", raw, mark, marks[mark])
		}
		marks[mark] = raw
		if len(faults) != 1 || !strings.Contains(faults[0], "pendingToken") {
			t.Errorf("%s: faults %q, want one that names pendingToken", raw, faults)
		}
		if again, _ := read(`,"pendingToken":` + raw); again != mark {
			t.Errorf("%s reads as %q, then as %q", raw, mark, again)
		}
	}
}

// Core's own file has no platform: a token in it marks nothing.
func TestCoresOwnFileCarriesNoToken(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, storeFile), []byte(`{"format":1,"revision":3,"projections":{},"pendingToken":"a b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := NewFileBackend(dir).Read(t.Context())
	if err == nil {
		t.Errorf("Read = %+v, want it refused as a member Core does not write", stored)
	}
}
