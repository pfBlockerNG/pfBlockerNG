package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const hookClause = "server:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: ::1@5353\n# end pfBlockerNG DNS proxy"

// hookPlatform wraps p's settings job: a move answers with the clause it moved Unbound with, and every unbound op records the
// clause the takeover record held for the Resolver hook as pfSense's regeneration ran.
func hookPlatform(t *testing.T, l *listeners) *[]string {
	t.Helper()
	var seen []string
	inner := l.settings
	l.settings = func(req []byte) ([]byte, error) {
		var r struct{ Op, Action string }
		_ = json.Unmarshal(req, &r)
		if r.Op != "unbound" {
			return inner(req)
		}
		seen = append(seen, r.Action+":"+takenClause(t, l.taken))
		out, err := inner(req)
		if err == nil && r.Action == "move" && !strings.Contains(string(out), "error") {
			b, _ := json.Marshal(map[string]any{"version": 1, "block": hookClause})
			return b, nil
		}
		return out, err
	}
	return &seen
}

// takenClause is the clause the takeover record holds for the Resolver hook ("-" when there is no record).
func takenClause(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "-"
	}
	var rec struct{ Block string }
	if len(b) > 0 {
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatalf("takeover record %q: %v", b, err)
		}
	}
	return rec.Block
}

// locked is whether another process's lock holds path: the Resolver hook's test of a live takeover on the record's lock file
// (flock(2) LOCK_SH|LOCK_NB).
func locked(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}
	return errors.Is(err, syscall.EWOULDBLOCK)
}

// Scenario (#4303, owner 2026-12-05): the Resolver hook pfSense runs at every regeneration is the Outpost's. When Core serves in Unbound
// mode, the Outpost stages the hook, naming its takeover record, and the record holds the clause the move used under the Outpost's lock
// for as long as the takeover lasts; when it gives Unbound back, the record holds no clause before Unbound is regenerated, and goes once
// Unbound is back.
func TestTheOutpostStagesTheResolverHookAndHoldsItsClauseWhileItHasUnboundMoved(t *testing.T) {
	for _, end := range []string{"down", "core exit", "outpost stop"} {
		t.Run(end, func(t *testing.T) {
			p := &fakePlatform{mode: "unbound", port: freePort(t)}
			l := newTestListeners(t, p)
			l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
			seen := hookPlatform(t, l)

			askHeld(t, l, link.ListenersUp)

			staged, err := os.ReadFile(l.hook)
			if err != nil {
				t.Fatalf("the Resolver hook is not staged: %v", err)
			}
			if !strings.Contains(string(staged), "'"+l.taken+"'") || !strings.HasPrefix(string(staged), "<?php") {
				t.Errorf("the staged hook does not read the takeover record %s:\n%s", l.taken, staged)
			}
			if got := takenClause(t, l.taken); got != hookClause {
				t.Errorf("the takeover record holds %q, want the clause the move used", got)
			}
			if !locked(t, l.taken+".lock") {
				t.Errorf("the takeover record is not under the Outpost's lock: a hook would take it for one a crash left")
			}
			switch end {
			case "down":
				askHeld(t, l, link.ListenersDown)
			case "core exit":
				l.coreGone()
			case "outpost stop":
				l.stop()
			}
			if want := []string{"move:", "start:"}; !slices.Equal(*seen, want) {
				t.Errorf("unbound ops with the record's clause %q, want %q: no clause from the move's own regeneration on", *seen, want)
			}
			if got := takenClause(t, l.taken); got != "-" {
				t.Errorf("after Unbound is back the takeover record holds %q, want none", got)
			}
		})
	}
}

// Scenario: Standalone stops Unbound: the takeover record holds no clause, so a regeneration in the meantime moves nothing.
func TestStandaloneGivesTheResolverHookNoClause(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	hookPlatform(t, l)

	askHeld(t, l, link.ListenersUp)

	if got := takenClause(t, l.taken); got != "" {
		t.Errorf("the takeover record holds %q, want no clause", got)
	}
	if !locked(t, l.taken+".lock") {
		t.Errorf("the takeover record is not under the Outpost's lock")
	}
}
