// The decider in Core (#4303 slice B-c): the snapshot file is the base, Core's settings and unlocks the overlay, each change one
// generation swapped in whole.
package decider

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

var forwardedA = netip.MustParseAddr("192.0.2.1")

// hostedFrontend opens the decider on the snapshot of names, as Core does, with Core's default settings.
func hostedFrontend(t *testing.T, names ...string) (*Frontend, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, names...)
	dns, policy := coretest.Settings()
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	return f, path
}

func writeBlocking(t *testing.T, path string, names ...string) {
	t.Helper()
	dns, policy := coretest.Settings()
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "Feed_A", Group: "DNSBL_Test", LogFlag: "1", Rows: names}}}
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
}

// answers is the A addresses f answers name with; a forwarded query gets forwardedA, for alias.com through a CNAME to ads.org.
func answers(t *testing.T, f *Frontend, name string) []netip.Addr {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	fwd := func(query []byte) []byte {
		var m dnsmessage.Message
		if m.Unpack(query) != nil {
			return nil
		}
		m.Response = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA,
			Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: forwardedA.As4()}}}
		if target := dnsmessage.MustNewName("ads.org."); m.Questions[0].Name.String() == "alias.com." {
			m.Answers[0].Header.Name = target
			m.Answers = append([]dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: target}}}, m.Answers...)
		}
		b, _ := m.Pack()
		return b
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(f.Resolve(wire, "127.0.0.1", fwd, "UDP", "127.0.0.1", "")); err != nil {
		t.Fatalf("the answer for %s is not DNS: %v", name, err)
	}
	var out []netip.Addr
	for _, rr := range reply.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(a.A))
		}
	}
	return out
}

func blockedBy(t *testing.T, f *Frontend, name string) bool {
	t.Helper()
	got := answers(t, f, name)
	return len(got) > 0 && got[0] != forwardedA
}

// forwards reports whether name is answered with the forwarded address alone: allowed and resolved, not merely unanswered.
func forwards(t *testing.T, f *Frontend, name string) bool {
	t.Helper()
	got := answers(t, f, name)
	return len(got) == 1 && got[0] == forwardedA
}

// Scenario: an Update is done while queries come in. Given the decider serves snapshot A, when the load of snapshot B takes
// long, then a query meanwhile is answered from A whole, and once the load ends, from B whole.
func TestAQueryDuringALongLoadIsAnsweredByTheGenerationServed(t *testing.T) {
	f, path := hostedFrontend(t, "a.example")
	writeBlocking(t, path, "b.example")
	loaded, release := make(chan struct{}), make(chan struct{})
	loadSnapshot = func(path string) (*snapshot, error) {
		s, err := loadSnapshotFile(path)
		close(loaded)
		<-release
		return s, err
	}
	t.Cleanup(func() { loadSnapshot = loadSnapshotFile })
	done := make(chan error)
	go func() { done <- f.Reload(nil) }()
	<-loaded

	if !blockedBy(t, f, "a.example") || blockedBy(t, f, "b.example") {
		t.Errorf("during the load: a.example blocked %t, b.example blocked %t; want generation A whole", blockedBy(t, f, "a.example"),
			blockedBy(t, f, "b.example"))
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if blockedBy(t, f, "a.example") || !blockedBy(t, f, "b.example") {
		t.Errorf("after the load: a.example blocked %t, b.example blocked %t; want generation B whole", blockedBy(t, f, "a.example"),
			blockedBy(t, f, "b.example"))
	}
}

// A decider opened with no snapshot file serves no DNSBL and says so; the first file that loads ends it.
func TestWithNoSnapshotTheDNSBLIsReportedDegradedUntilOneLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	if parts := f.Degraded(); len(parts) != 1 || parts[0].Part != partDNSBL {
		t.Fatalf("Degraded = %+v, want the DNSBL lost", parts)
	}
	if err := f.Reload(nil); err == nil {
		t.Fatal("Reload of no file succeeded")
	}
	writeBlocking(t, path, "late.example")
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if parts := f.Degraded(); len(parts) != 0 || !blockedBy(t, f, "late.example") {
		t.Errorf("after a load: Degraded = %+v, late.example blocked %t; want the DNSBL served", parts, blockedBy(t, f, "late.example"))
	}
}

// A decider opened with no snapshot file counts the blocks of the first one that loads: its generation has the groups' epochs.
func TestTheFirstSnapshotThatLoadsHasItsBlocksCounted(t *testing.T) {
	path, stats := filepath.Join(t.TempDir(), "dnsbl.snapshot"), t.TempDir()
	db := filepath.Join(stats, DNSBLStatsFile)
	sqlExec(t, db, sqlCustomGroups(0, "DNSBL_Test")...)
	dns, policy := coretest.Settings()
	f, err := Open(Options{StatsDir: stats, LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	writeBlocking(t, path, "late.example")
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !blockedBy(t, f, "late.example") {
		t.Fatal("late.example is not blocked")
	}
	f.Close() // writes what is queued
	if got := sqlValue(t, db, "SELECT COALESCE(SUM(count), 0) FROM dns_metric_totals WHERE owner = 'DNSBL_Test'"); got != int64(1) {
		t.Errorf("%v blocks of DNSBL_Test are counted, want 1", got)
	}
}

// A temporary unlock is merged into the generation served, and widens a user whitelist entry rather than narrowing it.
func TestAnUnlockLiftsTheBlockUntilTheNextSetOfUnlocks(t *testing.T) {
	f, _ := hostedFrontend(t, "ads.example")
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "ads.example"}})
	if blockedBy(t, f, "ads.example") {
		t.Error("an unlocked name is still blocked")
	}
	f.SetUnlocks(nil)
	if !blockedBy(t, f, "ads.example") {
		t.Error("a name locked again is not blocked")
	}
}

// Issue #4107: an exact allow of a name leaves open the names below it that a weaker allow of the same name covers, and gives them that
// allow's band only: a block that beats the weaker allow still does.
func TestAnExactAllowKeepsAWeakerAllowOfTheNamesBelow(t *testing.T) {
	for _, weaker := range []struct{ name, mode, row string }{{"exception", "", "@@||x.example^"}, {"Permit feed", "permit", "x.example"}, {"none", "", "other.example"}} {
		for _, exact := range []struct {
			name      string
			whitelist []string
			unlocks   []dnsbl.Unlock
			row       string
		}{
			{name: "no exact allow"},
			{name: "whitelist", whitelist: []string{"x.example"}},
			{name: "unlock", unlocks: []dnsbl.Unlock{{Domain: "x.example"}}},
			{name: "whitelist and unlock", whitelist: []string{"x.example"}, unlocks: []dnsbl.Unlock{{Domain: "x.example"}}},
			{name: "important exact exception", row: `@@/^x\.example$/$important`},
		} {
			t.Run(weaker.name+", "+exact.name, func(t *testing.T) {
				feeds := []dnsbl.Feed{
					{Name: "Allow", Group: "DNSBL_Allow", LogFlag: "1", Mode: weaker.mode, Rows: []string{weaker.row}},
					{Name: "Block", Group: "DNSBL_Block", LogFlag: "1", Rows: []string{"x.example", "b.x.example", "||i.x.example^$important"}},
					{Name: "Own", Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Rows: []string{"c.x.example"}},
				}
				if exact.row != "" {
					feeds[1].Rows = append(feeds[1].Rows, exact.row)
				}
				path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
				dns, policy := coretest.Settings()
				if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1", Feeds: append(feeds, permitsOf(exact.whitelist...))}, dns, policy); err != nil {
					t.Fatalf("WriteSnapshot: %v", err)
				}
				f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				t.Cleanup(f.Close)
				f.SetUnlocks(exact.unlocks)
				covered := weaker.name != "none"
				for name, blocked := range map[string]bool{
					"x.example":   !covered && exact.name == "no exact allow",
					"b.x.example": !covered,
					"i.x.example": true, // an $important block beats a feed's allow
					"c.x.example": true, // so does the user's own block
				} {
					if gotBlocked, resolves := blockedBy(t, f, name), forwards(t, f, name); gotBlocked != blocked || resolves == blocked {
						t.Errorf("%s: blocked %t, resolves %t; want blocked %t", name, gotBlocked, resolves, blocked)
					}
				}
			})
		}
	}
}

// What a control command changed at runtime survives an Update's load and a settings change (#4584), until DNSBL Control is off.
func TestAControlBypassSurvivesALoadAndASettingsChangeUntilControlIsOff(t *testing.T) {
	f, _ := controlFrontend(t)
	m := f.module
	ctlApply(m, "python_control", "addbypass", "10-0-0-6")
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	live := m.snapshot.Load()
	if _, ok := live.gpListDB["10.0.0.6"]; !ok || !live.settings.gpListDB {
		t.Errorf("the load lost the runtime bypass: gpListDB %v, gate %t", live.gpListDB, live.settings.gpListDB)
	}
	for _, control := range []bool{true, false} {
		dns, policy := coretest.Settings()
		dns["control"] = control
		if err := f.SetSettings(dns, policy); err != nil {
			t.Fatalf("SetSettings: %v", err)
		}
		if _, ok := m.snapshot.Load().gpListDB["10.0.0.6"]; ok != control {
			t.Errorf("after a settings change with DNSBL Control %t: bypassed %t", control, ok)
		}
	}
}

// issue #1508: a temporary lock beats the whitelist for the domain and the names below it a feed lists, keyed as a query
// name is (lowercase, no trailing dot).
func TestATemporaryLockBlocksTheWhitelistedDomainAndTheNamesBelowIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	set := dnsbl.Set{BuiltinLogFlag: "1",
		Feeds: []dnsbl.Feed{permitsOf("w.example", ".p.example"), {Name: "Feed_A", Group: "DNSBL_Test", LogFlag: "1", Rows: []string{"w.example", "sub.p.example"}}}}
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	for _, name := range []string{"w.example", "sub.p.example"} {
		if !forwards(t, f, name) {
			t.Fatalf("before: whitelisted %s answers %v; want %v", name, answers(t, f, name), forwardedA)
		}
	}
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "W.Example.", Lock: true}, {Domain: "p.example", Lock: true}})
	for _, name := range []string{"w.example", "sub.p.example"} {
		if !blockedBy(t, f, name) {
			t.Errorf("%s, under a temporary lock, is not blocked: %v", name, answers(t, f, name))
		}
	}
}

// issue #1508: an unlock below a locked domain wins only for the names it allows (itself and its www.), so the lock still
// blocks a name below the unlocked one, though a wildcard whitelist allows it.
func TestAnUnlockBelowATemporaryLockLiftsTheLockOnlyWhereItAllows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	set := dnsbl.Set{BuiltinLogFlag: "1",
		Feeds: []dnsbl.Feed{permitsOf(".p.example"), {Name: "Feed_A", Group: "DNSBL_Test", LogFlag: "1", Rows: []string{"x.p.example", "www.x.p.example", "sub.x.p.example"}}}}
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "p.example", Lock: true}, {Domain: "x.p.example"}})
	for _, name := range []string{"x.p.example", "www.x.p.example"} {
		if !forwards(t, f, name) {
			t.Errorf("%s, unlocked below a lock of p.example, answers %v; want %v", name, answers(t, f, name), forwardedA)
		}
	}
	if !blockedBy(t, f, "sub.x.p.example") {
		t.Errorf("sub.x.p.example, below the unlock of x.p.example and under the lock of p.example, is not blocked: %v",
			answers(t, f, "sub.x.p.example"))
	}
}

// issue #1508: the closest entry that reaches a name wins the other way too: a lock below an unlock blocks the name it
// locks, though the unlock above reaches that name (an unlock reaches its www.) and a wildcard whitelist allows it.
func TestATemporaryLockBelowAnUnlockBlocksTheNameItLocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	set := dnsbl.Set{BuiltinLogFlag: "1",
		Feeds: []dnsbl.Feed{permitsOf(".p.example"), {Name: "Feed_A", Group: "DNSBL_Test", LogFlag: "1", Rows: []string{"x.p.example", "www.x.p.example"}}}}
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "x.p.example"}, {Domain: "www.x.p.example", Lock: true}})
	if !blockedBy(t, f, "www.x.p.example") {
		t.Errorf("www.x.p.example, locked below the unlock of x.p.example, answers %v; want blocked", answers(t, f, "www.x.p.example"))
	}
	if !forwards(t, f, "x.p.example") {
		t.Errorf("x.p.example, unlocked above the lock, answers %v; want %v", answers(t, f, "x.p.example"), forwardedA)
	}
}

// issue #1508: a snapshot that does not load keeps the generation served, but serves on it the temporary unlocks and locks
// Core holds now. Scenario: a lock ends at its expiry while an Update runs, and the file that Update wrote does not load;
// then the whitelist allows the domain again, and the feed still blocks the names it lists.
func TestASnapshotThatDoesNotLoadStillServesTheUnlocksAndLocksCoreHoldsNow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	set := dnsbl.Set{BuiltinLogFlag: "1",
		Feeds: []dnsbl.Feed{permitsOf("w.example"), {Name: "Feed_A", Group: "DNSBL_Test", LogFlag: "1", Rows: []string{"w.example", "b.example"}}}}
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "w.example", Lock: true}})
	if !blockedBy(t, f, "w.example") {
		t.Fatalf("before: w.example, under a temporary lock, answers %v; want blocked", answers(t, f, "w.example"))
	}
	// Replace atomically (never truncate the live mmap'd inode in place).
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(nil); err == nil {
		t.Fatal("Reload of a damaged snapshot returned no error")
	}
	if !forwards(t, f, "w.example") {
		t.Errorf("after the lock ended and the load failed, w.example answers %v; want %v", answers(t, f, "w.example"), forwardedA)
	}
	if !blockedBy(t, f, "b.example") {
		t.Errorf("after the failed load, b.example, which the feed lists, answers %v; want blocked", answers(t, f, "b.example"))
	}
}

// TLD Allow turns DNSBL on by itself, with no list (issue #4806), but not over a DNSBL Control "disable", which each new
// generation keeps.
func TestAControlDisableHoldsOverTLDAllowInEachGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := tldAllowSaved(map[string]any{"control": true}, "com")
	if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(tldAllowPSL)}, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f := openOn(t, path, dns, policy)
	if !blockedBy(t, f, "example.org") {
		t.Fatalf("before: example.org answers %v, want blocked", answers(t, f, "example.org"))
	}
	ctlApply(f.module, "python_control", "disable")
	f.SetUnlocks(nil)
	if !forwards(t, f, "example.org") {
		t.Errorf("after an unlock change: example.org answers %v, want DNSBL still off", answers(t, f, "example.org"))
	}
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !forwards(t, f, "example.org") {
		t.Errorf("after an Update: example.org answers %v, want DNSBL still off", answers(t, f, "example.org"))
	}
}
