package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Scenario: the record of what a Custom Source was resolved from goes with its list (issue #5857): one beside another list would keep that list
// from being resolved.
// GIVEN a new list that cannot be kept WHEN the lists are kept THEN neither is its record;
// GIVEN a record that cannot be kept WHEN its new list is THEN the record of the list before it goes;
// GIVEN a list that is there without its record WHEN the lists are put back THEN the record is not.
func TestARecordIsKeptAndPutBackOnlyWithItsList(t *testing.T) {
	t.Parallel()
	live, kept := t.TempDir(), t.TempDir()
	k := keptLists{live: live, kept: kept, files: [][]string{{"L.parsed.ip", "L.orig.names"}, {"M.parsed.ip"}}}
	for _, name := range []string{"L.parsed.ip", "L.orig.names", "M.parsed.ip"} {
		touch(t, filepath.Join(live, name), "new")
	}
	at := time.Unix(1000, 0) // not that of the folder below, which would pass for a copy of the list
	if err := os.Chtimes(filepath.Join(live, "L.parsed.ip"), at, at); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, filepath.Join(kept, "L.parsed.ip")) // no file can take its place
	if err := k.keep(); err == nil {
		t.Error("keep: want the error of the list")
	}
	if exists(filepath.Join(kept, "L.orig.names")) || !exists(filepath.Join(kept, "M.parsed.ip")) {
		t.Error("keep: want the other feed's list and not the record")
	}

	lose(t, filepath.Join(kept, "L.parsed.ip"))
	if err := k.keep(); err != nil {
		t.Fatal(err)
	}
	lose(t, filepath.Join(live, "L.orig.names"))
	touch(t, filepath.Join(live, "L.parsed.ip"), "newer")
	mkdirs(t, filepath.Join(live, "L.orig.names")) // cannot be read as a file
	if err := k.keep(); err == nil || exists(filepath.Join(kept, "L.orig.names")) {
		t.Errorf("keep of a new list without its record: %v, want an error and no record", err)
	}
	lose(t, filepath.Join(live, "L.orig.names"))
	touch(t, filepath.Join(live, "L.orig.names"), "newer")
	if err := k.keep(); err != nil {
		t.Fatal(err)
	}
	lose(t, filepath.Join(live, "L.orig.names"))
	if err := k.restore(); err != nil || exists(filepath.Join(live, "L.orig.names")) {
		t.Errorf("restore beside the list: %v, want no record", err)
	}
	lose(t, filepath.Join(live, "L.parsed.ip"))
	if err := k.restore(); err != nil || !exists(filepath.Join(live, "L.orig.names")) {
		t.Errorf("restore of both: %v, want the record", err)
	}
}
