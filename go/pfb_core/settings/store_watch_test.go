package settings

import (
	"errors"
	"testing"
)

// Issue #4623: whoever watches the store hears of every revision it moves to, a read of the backend that finds the
// configuration changed behind Core's back included, and of nothing else: a read that finds the same revision, or fails, is
// silent.
func TestWatchHearsEachRevisionTheStoreMovesTo(t *testing.T) {
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"decisionCacheMax": int64(5000)}})
	st := storeOver(t, b)
	var heard int
	st.Watch(func() { heard++ })

	// Scenario: a reload at the same revision moves nothing
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if heard != 0 {
		t.Fatalf("a reload at the revision held told the watcher %d times, want 0", heard)
	}

	// Scenario: a reload that finds the configuration moved behind Core's back
	b.revision, b.values = 2, map[string]map[string]any{"dns": {"decisionCacheMax": int64(9000)}}
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if heard != 1 {
		t.Fatalf("a reload that found revision 2 told the watcher %d times, want 1", heard)
	}

	// Scenario: a failed read keeps the revision held and tells no one
	b.readErr = errors.New("the backend is down")
	if _, err := st.Reload(t.Context()); err == nil {
		t.Fatal("Reload over a failing backend succeeded")
	}
	if heard != 1 {
		t.Fatalf("a failed reload told the watcher; heard %d times in all, want 1", heard)
	}
	b.readErr = nil

	// Scenario: a save moves the revision
	if _, err := st.Save(t.Context(), 2, changes(t, `{"dns": {"cnameValidation": true}}`)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if heard != 2 {
		t.Errorf("a save to revision 3 left the watcher at %d calls, want 2", heard)
	}
}

// Issue #4623: a save whose backend normalizes what it took (same revision, other values) is heard once Core holds the
// normalized values, so that a watcher serving what it is told about never stays on the submitted ones.
func TestWatchHearsTheValuesASaveReadsBack(t *testing.T) {
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"decisionCacheMax": int64(5000)}})
	b.afterWrite = func(b *refreshBackend) { b.values["dns"]["decisionCacheMax"] = int64(9000) }
	st := storeOver(t, b)
	var seen []any
	st.Watch(func() { seen = append(seen, decisionCacheMax(t, st)) })

	if _, err := st.Save(t.Context(), 1, changes(t, `{"dns": {"decisionCacheMax": 1000}}`)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if held := decisionCacheMax(t, st); held != int64(9000) {
		t.Fatalf("after the save Core holds decisionCacheMax %v, want the backend's normalized 9000", held)
	}
	if len(seen) == 0 || seen[len(seen)-1] != int64(9000) {
		t.Errorf("the watcher was told while Core held %v in turn, want its last call once Core held 9000", seen)
	}
}

// Issue #4454: the store tells every watcher, not only the last one set: Core's SPOA lists follow the settings it holds beside
// pfB-DNS, whichever read moved them.
func TestEveryWatcherHearsEachChange(t *testing.T) {
	b := newRefreshBackend(1, map[string]map[string]any{"dns": {"decisionCacheMax": int64(5000)}})
	st := storeOver(t, b)
	var first, second int
	st.Watch(func() { first++ })
	st.Watch(func() { second++ })
	b.revision, b.values = 2, map[string]map[string]any{"dns": {"decisionCacheMax": int64(9000)}}
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if first != 1 || second != 1 {
		t.Errorf("a reload that found revision 2 told the watchers %d and %d times, want once each", first, second)
	}
}
