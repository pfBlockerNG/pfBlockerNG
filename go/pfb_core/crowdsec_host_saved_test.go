package main

import (
	"os"
	"testing"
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
