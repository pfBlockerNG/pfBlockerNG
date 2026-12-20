package crowdsec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// savedHarness is a harness whose daemon answers the SPOA and keeps its decisions in a file of a temporary folder.
func savedHarness(t *testing.T, replies ...lapiReply) *harness {
	t.Helper()
	h := newHarness(t, replies...)
	h.cfg.SPOA, h.cfg.DecisionsFile = true, filepath.Join(t.TempDir(), "decisions.json")
	h.d = newDaemon(h.cfg, h.d.log, h.pf, h.d.api, func() time.Time { return h.now })
	return h
}

// A delta that names only a decision the bouncer does not hold changes no decision, so the file is not written again.
func TestADeltaThatChangesNoDecisionDoesNotWriteTheFile(t *testing.T) {
	unknown := `{"new":[],"deleted":[{"id":99,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.99","duration":"0s","scenario":"s"}]}`
	h := savedHarness(t, ok(handoverBody), ok(unknown))
	ctx := context.Background()
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(h.cfg.DecisionsFile)
	if err != nil {
		t.Fatalf("before-state: the first pull saved no decisions: %v", err)
	}
	h.now = h.now.Add(time.Hour)
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	if now, err := os.Stat(h.cfg.DecisionsFile); err != nil || !os.SameFile(first, now) {
		t.Errorf("a delta deleting a decision the bouncer never held wrote the file again (stat: %v)", err)
	}
}

// A decisions file that is not an absolute path keeps none: Core started without a database folder writes nothing into its
// working folder.
func TestARelativeDecisionsFileKeepsNone(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	lapi := newStubLAPI(t, ok(handoverBody))
	b, err := start(Config{APIURL: lapi.srv.URL + "/", APIKey: testKey, SPOA: true, DecisionsFile: "decisions.json"},
		textPort(io.Discard), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	waitStatus(t, b, "the first pull", func(st *Status) bool { return st.LastPull != 0 })
	b.Stop()
	if _, err := os.Stat(filepath.Join(dir, "decisions.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a relative decisions file was written into the working folder (stat: %v)", err)
	}
}

// Starts that fail before the bouncer runs (its tables cannot be made yet, as at boot before the Outpost) do not log the saved
// decisions again at each retry: the line comes with the start that succeeds.
func TestStartsThatFailDoNotLogTheSavedDecisions(t *testing.T) {
	cfg, _ := savedRun(t)
	if err := os.WriteFile(cfg.DecisionsFile, []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &lockedWriter{w: &bytes.Buffer{}}
	failing := newFakeTables()
	failing.failOn = func(tablesCall) error { return errors.New("the Outpost is not up") }
	for range 3 {
		if _, err := start(cfg, textPort(logs), new(slog.LevelVar), failing, nil); err == nil {
			t.Fatal("start with tables that cannot be made = nil; want its error")
		}
	}
	b, err := start(cfg, textPort(logs), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	if n := strings.Count(logs.String(), "saved SPOA decisions"); n != 1 {
		t.Errorf("three failed starts and one that succeeds log the unusable file %d times; want once. Log:\n%s", n, logs)
	}
}
