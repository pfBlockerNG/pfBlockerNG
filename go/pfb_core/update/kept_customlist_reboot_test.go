package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// GIVEN a new list that cannot be kept, and one that cannot be put back
// THEN the error is reported and the other lists are kept and put back.
func TestAListThatCannotBeKeptCostsItsOwnAlone(t *testing.T) {
	t.Parallel()
	live, kept := t.TempDir(), t.TempDir()
	k := keptLists{live: live, kept: kept, files: []string{"L.parsed.ip", "M.parsed.ip"}}
	touch(t, filepath.Join(live, "L.parsed.ip"), "new")
	touch(t, filepath.Join(live, "M.parsed.ip"), "new")
	at := time.Unix(1000, 0) // not that of the folder below, which would pass for a copy of the list
	if err := os.Chtimes(filepath.Join(live, "L.parsed.ip"), at, at); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, filepath.Join(kept, "L.parsed.ip")) // no file can take its place
	if err := k.keep(); err == nil || !exists(filepath.Join(kept, "M.parsed.ip")) {
		t.Errorf("keep: %v, want the error of one list and the other kept", err)
	}
	lose(t, filepath.Join(live, "L.parsed.ip"))
	lose(t, filepath.Join(live, "M.parsed.ip"))
	if err := k.restore(); err == nil || !exists(filepath.Join(live, "M.parsed.ip")) {
		t.Errorf("restore: %v, want the error of one list and the other put back", err)
	}
}
