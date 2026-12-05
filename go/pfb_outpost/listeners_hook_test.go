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

// liveRecord is the takeover record of the fake platform's Unbound mode: pfB-DNS serves lo0, and Unbound's backend is the default pair on
// IPv4 loopback. The Resolver hook moves the Resolver from it and has pfSense grant those interfaces at each regeneration.
const liveRecord = `{"interfaces":["lo0"],"port":"5353","loopback":"127.0.0.1"}`

// hookPlatform wraps l's settings job: every unbound op records the takeover record the Resolver hook read as pfSense's regeneration
// ran, after its action, with "+regenerate" when the Outpost asked for a new move.
func hookPlatform(t *testing.T, l *listeners) *[]string {
	t.Helper()
	var seen []string
	inner := l.settings
	l.settings = func(req []byte) ([]byte, error) {
		var r struct {
			Op, Action string
			Regenerate bool
		}
		_ = json.Unmarshal(req, &r)
		if r.Op == "unbound" {
			action := r.Action
			if r.Regenerate {
				action += "+regenerate"
			}
			seen = append(seen, action+":"+takenRecord(t, l.taken))
		}
		return inner(req)
	}
	return &seen
}

// takenRecord is the takeover record as the Resolver hook reads it ("-" when there is none).
func takenRecord(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "-"
	}
	return string(b)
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
// mode, the Outpost stages the hook, naming its takeover record, and records the interfaces pfB-DNS serves and Unbound's backend under its
// lock before it asks for the move, so the move's own regeneration is the hook's; it holds them while the takeover lasts. When it gives
// Unbound back, the record names nothing before Unbound is regenerated, and goes once Unbound is back.
func TestTheOutpostStagesTheResolverHookAndRecordsItsTakeoverBeforeTheMove(t *testing.T) {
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
			if got := takenRecord(t, l.taken); got != liveRecord {
				t.Errorf("the takeover record holds %s, want %s", got, liveRecord)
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
			if want := []string{"move+regenerate:" + liveRecord, "start:{}"}; !slices.Equal(*seen, want) {
				t.Errorf("unbound ops with the record the hook read %q, want %q", *seen, want)
			}
			if got := takenRecord(t, l.taken); got != "-" {
				t.Errorf("after Unbound is back the takeover record holds %s, want none", got)
			}
		})
	}
}

// Scenario: an Up asks for the move again (pfSense may have started Unbound as config.xml has it since). With the takeover it recorded
// before, the move needs no new regeneration; when pfB-DNS serves other interfaces, the record changes and the move regenerates.
func TestAnUpRegeneratesTheMoveOnlyForANewTakeover(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	seen := hookPlatform(t, l)

	askHeld(t, l, link.ListenersUp)
	askHeld(t, l, link.ListenersUp)
	p.mu.Lock()
	p.ifs = "lo0 lan"
	p.mu.Unlock()
	askHeld(t, l, link.ListenersUp)

	other := `{"interfaces":["lo0","lan"],"port":"5353","loopback":"127.0.0.1"}`
	if want := []string{"move+regenerate:" + liveRecord, "move:" + liveRecord, "move+regenerate:" + other}; !slices.Equal(*seen, want) {
		t.Errorf("unbound ops %q, want %q", *seen, want)
	}
}

// Scenario: Standalone stops Unbound: the takeover record names nothing, so a regeneration in the meantime moves nothing.
func TestStandaloneGivesTheResolverHookNoTakeover(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	hookPlatform(t, l)

	askHeld(t, l, link.ListenersUp)

	if got := takenRecord(t, l.taken); got != "{}" {
		t.Errorf("the takeover record holds %s, want {}", got)
	}
	if !locked(t, l.taken+".lock") {
		t.Errorf("the takeover record is not under the Outpost's lock")
	}
}

func TestASwitchToStandaloneClearsTheTakeoverItRecordedInUnboundMode(t *testing.T) {
	p := &fakePlatform{port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	hookPlatform(t, l)
	askHeld(t, l, link.ListenersUp)
	if got := takenRecord(t, l.taken); got != liveRecord {
		t.Fatalf("premise: Unbound mode records %s, want %s", got, liveRecord)
	}

	p.mode = "standalone"
	askHeld(t, l, link.ListenersUp)

	if got := takenRecord(t, l.taken); got != "{}" {
		t.Errorf("after the switch to Standalone the takeover record holds %s, want {}: a pfSense regeneration would move Unbound", got)
	}
}

// Scenario (#4303): pfSense require_once's the Resolver hook, so only the first services_unbound_configure() of a PHP process runs it:
// rc.linkup, an interface apply and pfB-DNS's VIP apply regenerate more than once, and the later regeneration gives Unbound the wildcard
// :53 and :853 next to pfB-DNS's sockets (probed on CE 2.8.1). While the Outpost has Unbound moved, an unbound.conf without the clause
// is moved again, by a regeneration in a process of its own; one with the clause is left alone.
func TestAnUnboundConfPfSenseRegeneratedWithoutTheClauseIsMovedAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	conf := filepath.Join(filepath.Dir(l.hook), "unbound.conf")
	seen := hookPlatform(t, l)
	askHeld(t, l, link.ListenersUp)
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write("server:\nport: 53\nserver:\n# pfBlockerNG DNS proxy\nport: 5354\n# end pfBlockerNG DNS proxy\n")
	l.recheck()
	if want := []string{"move+regenerate:" + liveRecord}; !slices.Equal(*seen, want) {
		t.Fatalf("a moved unbound.conf: unbound ops %q, want %q", *seen, want)
	}

	write("server:\nport: 53\ninterface-automatic: yes\n")
	l.recheck()
	if want := []string{"move+regenerate:" + liveRecord, "move+regenerate:" + liveRecord}; !slices.Equal(*seen, want) {
		t.Errorf("an unmoved unbound.conf: unbound ops %q, want %q", *seen, want)
	}

	askHeld(t, l, link.ListenersDown)
	l.recheck()
	if n := len(*seen); n != 3 {
		t.Errorf("with Unbound given back the Outpost moved it again: unbound ops %q", *seen)
	}
}
