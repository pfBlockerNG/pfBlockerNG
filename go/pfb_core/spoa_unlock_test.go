package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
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
	eng.holes = holes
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
	if got := spoaBlock(t, eng, "198.51.100.7", "pfB_Bad_v4"); got != "" {
		t.Errorf("198.51.100.7, asked for one alias, is blocked by %q, want it let in", got)
	}
	eng.crowdSec = func(context.Context, netip.Addr, spoa.Message, bool, bool) ([]spoa.Action, bool) { return nil, true }
	if _, blocked, _ := eng.Handle(context.Background(), []spoa.Message{{Name: "pfb-check", Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("198.51.100.7"))}}}}); !blocked {
		t.Error("an unlocked address that CrowdSec bans is let in")
	}
	eng.crowdSec = nil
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
	eng.holes = holes
	eng.Reload()
	if got := spoaBlock(t, eng, "198.51.100.8", ""); got != "pfB_Bad_v4" {
		t.Errorf("198.51.100.8 is blocked by %q, want pfB_Bad_v4", got)
	}
	if text, err := os.ReadFile(filepath.Join(dir, "index.json")); err != nil || string(text) != "{" {
		t.Errorf("the store's index = %q, %v, want it left alone", text, err)
	}
	if err := os.Remove(filepath.Join(dir, "index.json")); err != nil {
		t.Fatal(err)
	}
	eng.Reload()
	if got := spoaBlock(t, eng, "198.51.100.8", ""); got != "pfB_Bad_v4" {
		t.Errorf("without an index, 198.51.100.8 is blocked by %q, want pfB_Bad_v4", got)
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

// Scenario (#6786): GIVEN a Core whose HAProxy listener serves a list WHEN the page unlocks three addresses of it, and then locks two of them THEN
// HAProxy is told of each change at once, also while it asks. A continent's list, which no unlock lifts, blocks an unlocked address all along.
func TestHAProxyFollowsAnUnlockAndALock(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	db := spoaListFiles(t, map[string]string{"deny/Abuse.Feed_v4.txt": "192.0.2.0/24\n", "deny/pfB_Europe_v4.txt": "192.0.2.4\n"})
	store := holeStore(t)
	if _, err := store.Publish("ip-set/Europe/ipv4", []string{"192.0.2.4"}, map[string]any{"action": "deny", "listClass": "deny",
		"kept": []string{filepath.Join(db, "deny", "pfB_Europe_v4.txt")}}); err != nil {
		t.Fatal(err)
	}
	h, _ := newHoles(t, store, nil, &fakeTables{}, t.TempDir())
	eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith("")})
	eng.sets = store
	eng.holes = h
	eng.Reload()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() { // for the race detector
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				h.unlocked(netip.MustParseAddr("192.0.2.1"))
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	var all []update.IPHole
	for _, a := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		all = append(all, hole(a, "pfB_Abuse_v4", now.Add(time.Hour)))
	}
	for _, c := range []struct {
		when    string
		unlocks []update.IPHole
		blocked []string // by what each of the four is blocked
	}{
		{"before", nil, []string{"pfB_Abuse_v4", "pfB_Abuse_v4", "pfB_Abuse_v4", "pfB_Europe_v4"}},
		{"unlocked", all, []string{"", "", "", "pfB_Europe_v4"}},
		{"two locked", all[2:], []string{"pfB_Abuse_v4", "pfB_Abuse_v4", "", "pfB_Europe_v4"}},
	} {
		if c.unlocks != nil {
			if queued, err := h.set(ipUnlockRequest{Unlocks: c.unlocks}); err != nil || queued {
				t.Fatalf("%s: set = %v, %v; want it carried out", c.when, queued, err)
			}
		}
		for i, want := range c.blocked {
			if got := spoaBlock(t, eng, all[i].Address, ""); got != want {
				t.Errorf("%s: %s is blocked by %q, want %q", c.when, all[i].Address, got, want)
			}
		}
	}
}

// GIVEN two unlocked addresses WHEN one is locked, the other unlocked for longer and a third unlocked, and Core cannot store it THEN HAProxy is told of the
// lock alone: the firewall has the first address back in its tables, and was not asked for the third (#6786).
func TestAChangeOfTheUnlocksThatIsNotStoredOnlyBlocks(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clock := useWallClock(t, now)
	dir := filepath.Join(t.TempDir(), "sets")
	holes := newIPHoles(resources.Open(dir), filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	if err := holes.hold([]update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour)), hole("192.0.2.2", "pfB_Abuse_v4", now.Add(time.Hour)),
		hole("192.0.2.2", "pfB_Spam_v4", now.Add(time.Minute))}); err != nil { // the later of the two ends counts
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "no folder")
	if err := holes.hold([]update.IPHole{hole("192.0.2.2", "pfB_Abuse_v4", now.Add(3*time.Hour)), hole("192.0.2.3", "pfB_Abuse_v4", now.Add(time.Hour))}); err == nil {
		t.Fatal("hold = nil, want the error of the store")
	}
	wantUnlocked := func(when string, want map[string]bool) {
		t.Helper()
		for address, unlocked := range want {
			if got := holes.unlocked(netip.MustParseAddr(address)); got != unlocked {
				t.Errorf("%s: %s unlocked = %t, want %t", when, address, got, unlocked)
			}
		}
	}
	wantUnlocked("not stored", map[string]bool{"192.0.2.1": false, "192.0.2.2": true, "192.0.2.3": false})
	clock.set(now.Add(30 * time.Minute))
	wantUnlocked("before the later end", map[string]bool{"192.0.2.2": true})
	clock.set(now.Add(2 * time.Hour))
	wantUnlocked("after the stored end", map[string]bool{"192.0.2.2": false})
}
