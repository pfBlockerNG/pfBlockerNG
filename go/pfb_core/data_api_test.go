package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// feedData is every list folder and file ClearFeedData empties (issue #4450): root writes nothing in Core's database folder.
var feedData = []string{"original", "dnsbl", "dnsblorig", "deny", "permit", "match", "native", "ET", "snapshot", "masterfile", "mastercat"}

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
	m, ok := dataMethods(db, gate)["ClearFeedData"]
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
	kept := filepath.Join(db, "dnsbl_stats.sqlite")
	if err := os.WriteFile(kept, []byte("stats"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := clearFeedData(t, db, update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)); err != nil {
		t.Fatalf("ClearFeedData = %v, want success", err)
	}

	for _, name := range feedData {
		if _, err := os.Lstat(filepath.Join(db, name)); !os.IsNotExist(err) {
			t.Errorf("%s after ClearFeedData: %v, want it gone", name, err)
		}
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the statistics database after ClearFeedData: %v, want it kept", err)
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

	if err := clearFeedData(t, db, nil); err != nil {
		t.Fatalf("ClearFeedData = %v, want success", err)
	}

	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "sentinel" {
		t.Errorf("the link's target after ClearFeedData = %q, %v, want it untouched", b, err)
	}
	for _, name := range []string{"deny", "masterfile"} {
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

	if apiCode(during) != codeConflict {
		t.Errorf("ClearFeedData during an Update = %v, want conflict", during)
	}
	if _, err := os.Stat(filepath.Join(db, "deny", "list.txt")); err != nil {
		t.Errorf("the lists after a refused ClearFeedData: %v, want them kept", err)
	}
}
