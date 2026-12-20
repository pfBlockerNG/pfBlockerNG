package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Turning the bouncer off removes the SPOA decisions it saved, as it empties its tables: a bouncer turned on again later answers
// only what its LAPI tells it (#4391).
func TestTurningTheBouncerOffRemovesItsSavedDecisions(t *testing.T) {
	values := bouncerOn("https://lapi.test/")
	values["spoa"] = true
	h := newCSHarness(t, values, true)
	h.next()
	<-h.started
	if err := os.WriteFile(h.host.decisionsFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h.set(map[string]any{"enabled": false, "lapiUrl": "https://lapi.test/", "apiKey": "k"}, true)
	if e := h.next(); e != "flush" {
		t.Fatalf("event = %q; want the tables emptied", e)
	}
	if _, err := os.Stat(h.host.decisionsFile); !os.IsNotExist(err) {
		t.Errorf("with the bouncer off, its saved decisions are still there (stat: %v)", err)
	}
}

// A Core given no database folder keeps no saved decisions (its file name is then relative): turning the bouncer off removes no
// file of that name from Core's working folder.
func TestTurningTheBouncerOffWithoutADatabaseFolderRemovesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("crowdsec_decisions.json", []byte(`not Core's`), 0o600); err != nil {
		t.Fatal(err)
	}
	values := bouncerOn("https://lapi.test/")
	values["spoa"] = true
	h := newCSHarnessSaving(t, values, true, time.Millisecond, filepath.Join("", "crowdsec_decisions.json"))
	h.next()
	<-h.started
	h.set(map[string]any{"enabled": false, "lapiUrl": "https://lapi.test/", "apiKey": "k"}, true)
	if e := h.next(); e != "flush" {
		t.Fatalf("event = %q; want the tables emptied", e)
	}
	if _, err := os.Stat(filepath.Join(dir, "crowdsec_decisions.json")); err != nil {
		t.Errorf("turning the bouncer off removed crowdsec_decisions.json from the working folder (stat: %v)", err)
	}
}
