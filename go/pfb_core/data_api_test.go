package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// feedData is every list folder and file ClearFeedData empties (issue #4450): root writes nothing in Core's database folder.
var feedData = []string{"original", "dnsbl", "dnsblorig", "deny", "permit", "match", "native", "ET", "snapshot", "masterfile", "mastercat"}

// keptLists is the folder of the copies of db's lists in these tests: in Core's state folder, beside db.
func keptLists(db string) string { return db + "-state/lists" }

func plantFeedData(t *testing.T, db string) {
	t.Helper()
	for _, name := range feedData {
		p := filepath.Join(db, name)
		if name != "masterfile" && name != "mastercat" {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			p = filepath.Join(p, "list.txt")
		}
		if err := os.WriteFile(p, []byte("192.0.2.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func clearFeedData(t *testing.T, db string, gate *update.Gate) error {
	t.Helper()
	m, ok := dataMethods(db, keptLists(db), gate)["ClearFeedData"]
	if !ok || !m.mutating {
		t.Fatalf("ClearFeedData = %+v (served %v), want a mutating method", m, ok)
	}
	_, err := m.call(context.Background(), []byte(`{"requestId":"clear-1"}`))
	return err
}

// The wizard reset asks Core to empty its lists: each list folder and file goes, and what else the database folder holds stays.
func TestClearFeedDataRemovesTheListsAndKeepsTheRest(t *testing.T) {
	db := t.TempDir()
	plantFeedData(t, db)
	stats := []string{"pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite"}
	for _, name := range stats {
		if err := os.WriteFile(filepath.Join(db, name), []byte("stats"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	kept := filepath.Join(keptLists(db), "ip", "A_v4.parsed.ip") // issue #5002: else the next Update puts the list back
	if err := os.MkdirAll(filepath.Dir(kept), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := clearFeedData(t, db, update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)); err != nil {
		t.Fatalf("ClearFeedData = %v, want success", err)
	}
	if _, err := os.Lstat(keptLists(db)); !os.IsNotExist(err) {
		t.Errorf("the copies of the lists after ClearFeedData: %v, want them gone", err)
	}

	for _, name := range feedData {
		if _, err := os.Lstat(filepath.Join(db, name)); !os.IsNotExist(err) {
			t.Errorf("%s after ClearFeedData: %v, want it gone", name, err)
		}
	}
	for _, name := range stats {
		if b, err := os.ReadFile(filepath.Join(db, name)); err != nil || string(b) != "stats" {
			t.Errorf("the statistics database %s after ClearFeedData = %q, %v, want it kept", name, b, err)
		}
	}
	// nothing left to clear is no failure
	if err := clearFeedData(t, db, nil); err != nil {
		t.Errorf("ClearFeedData of an empty folder = %v, want success", err)
	}
}

// A list folder that is a link is removed as a link: what it points at stays.
func TestClearFeedDataNeverFollowsALink(t *testing.T) {
	db, outside := t.TempDir(), t.TempDir()
	sentinel := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("sentinel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(db, "deny")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(db, "masterfile")); err != nil {
		t.Fatal(err)
	}
	// a link inside a list folder is removed with the folder, never followed
	if err := os.MkdirAll(filepath.Join(db, "permit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(db, "permit", "inner")); err != nil {
		t.Fatal(err)
	}

	if err := clearFeedData(t, db, nil); err != nil {
		t.Fatalf("ClearFeedData = %v, want success", err)
	}

	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "sentinel" {
		t.Errorf("the link's target after ClearFeedData = %q, %v, want it untouched", b, err)
	}
	for _, name := range []string{"deny", "masterfile", "permit"} {
		if _, err := os.Lstat(filepath.Join(db, name)); !os.IsNotExist(err) {
			t.Errorf("the link %s after ClearFeedData: %v, want it gone", name, err)
		}
	}
}

// An Update writes the lists: while one runs, ClearFeedData clears nothing and answers conflict.
func TestClearFeedDataConflictsWhileAnUpdateRuns(t *testing.T) {
	db := t.TempDir()
	plantFeedData(t, db)
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	var during error
	if err := gate.Hold(func() error { during = clearFeedData(t, db, gate); return nil }); err != nil {
		t.Fatal(err)
	}

	// the admission is also held by Core's maintenance (its log trim), so the answer names both, and what to do
	if msg := fmt.Sprint(during); apiCode(during) != codeConflict || !strings.Contains(msg, "maintenance") || !strings.Contains(msg, "ask again") {
		t.Errorf("ClearFeedData during an Update = %v, want conflict, naming the maintenance too and saying to ask again", during)
	}
	wantFeedData(t, db)
}

func wantFeedData(t *testing.T, db string) {
	t.Helper()
	for _, name := range feedData {
		p := filepath.Join(db, name)
		if name != "masterfile" && name != "mastercat" {
			p = filepath.Join(p, "list.txt")
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != "192.0.2.1\n" {
			t.Errorf("%s after a refused ClearFeedData = %q, %v, want it kept", name, b, err)
		}
	}
}

// A request Core does not understand removes nothing: its parameters are refused before the lists are touched.
func TestClearFeedDataRefusesAnUnknownParameter(t *testing.T) {
	db := t.TempDir()
	plantFeedData(t, db)

	_, err := dataMethods(db, keptLists(db), nil)["ClearFeedData"].call(context.Background(), []byte(`{"requestId":"clear-1","keep":["deny"]}`))

	if apiCode(err) != codeInvalidArgument {
		t.Errorf("ClearFeedData with an unknown parameter = %v, want invalid argument", err)
	}
	wantFeedData(t, db)
}

// A stopping Core admits nothing: the clear does not run, and the answer says nothing was removed.
func TestClearFeedDataOfAStoppingCoreRemovesNothing(t *testing.T) {
	db := t.TempDir()
	plantFeedData(t, db)
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	gate.Stop()

	err := clearFeedData(t, db, gate)

	if apiCode(err) != codeUnavailable || !strings.Contains(err.Error(), "nothing was removed") {
		t.Errorf("ClearFeedData of a stopping Core = %v, want unavailable, saying nothing was removed", err)
	}
	wantFeedData(t, db)
}

// Core serves ClearFeedData when started with its database folder, the wizard reset's way to it.
func TestCoreWithADatabaseFolderServesClearFeedData(t *testing.T) {
	dir := scratchDir(t)
	db := filepath.Join(dir, "db")
	plantFeedData(t, db)
	c := startCore(t, dir, "--db-dir", db)
	kept := filepath.Join(c.state, update.KeptListsDir)
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}

	if r := c.post("ClearFeedData", `{"requestId":"clear-1"}`); r.status != 200 {
		t.Fatalf("ClearFeedData = %d %s, want 200", r.status, r.body)
	}
	if _, err := os.Lstat(filepath.Join(db, "deny")); !os.IsNotExist(err) {
		t.Errorf("deny after ClearFeedData: %v, want it gone", err)
	}
	if _, err := os.Lstat(kept); !os.IsNotExist(err) {
		t.Errorf("the copies of the lists after ClearFeedData: %v, want them gone", err)
	}
}

// A list that cannot be removed is reported, and the others are still removed.
func TestClearFeedDataReportsAListItCouldNotRemove(t *testing.T) {
	db := t.TempDir()
	plantFeedData(t, db)
	stuck := filepath.Join(db, "permit")
	real := removeAll
	removeAll = func(p string) error {
		if p == stuck {
			return errors.New("operation not permitted")
		}
		return real(p)
	}
	t.Cleanup(func() { removeAll = real })

	err := clearFeedData(t, db, nil)

	if msg := fmt.Sprint(err); apiCode(err) != codeUnavailable || !strings.Contains(msg, "not all removed") ||
		!strings.Contains(msg, "operation not permitted") {
		t.Errorf("ClearFeedData with a stuck list = %v, want unavailable naming the failure", err)
	}
	for _, name := range feedData {
		_, err := os.Lstat(filepath.Join(db, name))
		if name == "permit" && err != nil || name != "permit" && !os.IsNotExist(err) {
			t.Errorf("%s after ClearFeedData with permit stuck: %v", name, err)
		}
	}
}
