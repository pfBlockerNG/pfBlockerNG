package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// GIVEN two addresses of a feed, one also in a Custom List WHEN both are unlocked THEN HAProxy is told at once that the first is not blocked, until
// the unlock ends, and that the Custom List blocks the second: no unlock lifts that (#6786, #5811).
func TestATemporaryUnlockLiftsTheBlockOfTheFeedsAlone(t *testing.T) {
	db := spoaListFiles(t, map[string]string{
		"deny/Bad.Feed_v4.txt":        "198.51.100.0/24\n",
		"deny/Bad.Mine_custom_v4.txt": "198.51.100.8\n",
		"deny/Worse.Feed_v4.txt":      "198.51.100.8\n",
	})
	store := resources.Open(t.TempDir())
	if _, err := store.Publish("ip-set/Bad/ipv4", []string{"198.51.100.0/24"}, map[string]any{"action": "deny", "listClass": "deny",
		"kept": []string{filepath.Join(db, "deny", "Bad.Mine_custom_v4.txt")}}); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith("")})
	holes := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	eng.sets = store
	eng.holes.Store(holes)
	eng.Reload()
	blocks := func(when, first string) {
		t.Helper()
		if got := spoaBlock(t, eng, "198.51.100.7", ""); got != first {
			t.Errorf("%s: 198.51.100.7 is blocked by %q, want %q", when, got, first)
		}
		for _, alias := range []string{"", "pfB_Bad_v4"} {
			if got := spoaBlock(t, eng, "198.51.100.8", alias); got == "" {
				t.Errorf("%s: 198.51.100.8 of a Custom List is let in (alias %q)", when, alias)
			}
		}
	}
	blocks("before the unlock", "pfB_Bad_v4")
	if err := holes.hold([]update.IPHole{hole("198.51.100.7", "pfB_Bad_v4", now.Add(time.Hour)),
		hole("198.51.100.8", "pfB_Bad_v4", now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	blocks("unlocked", "")
	if got := spoaBlock(t, eng, "198.51.100.8", "pfB_Worse_v4"); got != "" {
		t.Errorf("198.51.100.8 is blocked by %q, whose feed alone holds it, want it let in", got)
	}
	useWallClock(t, now.Add(2*time.Hour))
	blocks("after its end", "pfB_Bad_v4")
}

// GIVEN an unlocked address of a feed that a Custom List holds too WHEN Core cannot read which lists an unlock lifts THEN it lifts none, and the lists are
// served all the same; Core leaves the store alone, whose files are its writer's (#6786).
func TestAnUnlockLiftsNothingWhereTheSetsCannotBeRead(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"deny/Bad.Mine_custom_v4.txt": "198.51.100.8\n"})
	dir := t.TempDir()
	store := resources.Open(dir)
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	holes := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	if err := holes.hold([]update.IPHole{hole("198.51.100.8", "pfB_Bad_v4", now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "index.json"), "{")
	eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith("")})
	eng.sets = store
	eng.holes.Store(holes)
	eng.Reload()
	if got := spoaBlock(t, eng, "198.51.100.8", ""); got != "pfB_Bad_v4" {
		t.Errorf("198.51.100.8 is blocked by %q, want pfB_Bad_v4", got)
	}
	if text, err := os.ReadFile(filepath.Join(dir, "index.json")); err != nil || string(text) != "{" {
		t.Errorf("the store's index = %q, %v, want it left alone", text, err)
	}
}

// GIVEN a Core that holds an unlock WHEN it starts again THEN HAProxy is told of the unlock from the start (#6786).
func TestARestartedCoreKeepsTheUnlocksForHAProxy(t *testing.T) {
	store := resources.Open(t.TempDir())
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	if err := update.SetIPHoles(store, []update.IPHole{hole("198.51.100.7", "pfB_Bad_v4", now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	holes := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	if !holes.unlocked(netip.MustParseAddr("198.51.100.7")) || holes.unlocked(netip.MustParseAddr("198.51.100.8")) {
		t.Error("want 198.51.100.7 alone unlocked")
	}
}

// Scenario (#6786): GIVEN a Core that holds an unlock of an address of a feed WHEN HAProxy asks it THEN the unlocked address alone is let in.
func TestCoreTellsHAProxyOfItsUnlocks(t *testing.T) {
	dir := scratchDir(t)
	sets, socket := filepath.Join(dir, "resources"), filepath.Join(dir, "spoa", "core.sock")
	if err := update.SetIPHoles(resources.Open(sets), []update.IPHole{hole("198.51.100.7", "pfB_Bad_v4", time.Now().Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	startSPOACore(t, dir, spoaLists, "--spoa-socket", socket, "--resource-dir", sets)
	for address, want := range map[string]string{"198.51.100.7": "allow", "198.51.100.8": "ban"} {
		if got := remediationAt(t, socket, address); got != want {
			t.Errorf("HAProxy is told %q of %s, want %q", got, address, want)
		}
	}
}
