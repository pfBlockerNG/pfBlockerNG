// Issue #4986: a DNSBL snapshot that does not load is replaced by the one before it, and with neither clients get SERVFAIL, never an
// unfiltered answer.
package decider

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

func openSnapshot(t *testing.T, path string) *Frontend {
	t.Helper()
	dns, policy := coretest.Settings()
	return openOn(t, path, dns, policy)
}

func damage(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-20] ^= 1                       // corrupt the v4 footer so both synchronous open and CheckSnapshot refuse it
	if err := os.Remove(path); err != nil { // a file of its own: another name of the old one keeps its bytes
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// rcodeFor is the RCODE client gets for name, whose upstream answers NOERROR, and whether the upstream was asked.
func rcodeFor(t *testing.T, f *Frontend, client, name string) (rcode dnsmessage.RCode, asked bool) {
	t.Helper()
	return rcodeOver(t, f, "UDP", client, name)
}

// rcodeOver is rcodeFor of a query over transport.
func rcodeOver(t *testing.T, f *Frontend, transport, client, name string) (rcode dnsmessage.RCode, asked bool) {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply := f.Resolve(wire, client, func(query []byte) []byte {
		asked = true
		r := append([]byte(nil), query...)
		r[2] |= 0x80
		return r
	}, transport, "192.0.2.53", "")
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil {
		t.Fatalf("the reply for %s is not DNS: %v", name, err)
	}
	return m.RCode, asked
}

func twoGenerations(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "first.example")
	writeBlocking(t, path, "second.example")
	return path
}

func TestADamagedSnapshotIsReplacedByThePreviousOne(t *testing.T) {
	path := twoGenerations(t)
	damage(t, path)
	f := openSnapshot(t, path)
	if !blockedBy(t, f, "first.example") || !forwards(t, f, "other.example") {
		t.Fatalf("first.example blocked %t, other.example resolved %t; want the previous snapshot served", blockedBy(t, f, "first.example"), forwards(t, f, "other.example"))
	}
	if st := f.Degraded(); len(st) != 1 || st[0].Part != partDNSBL || f.DNSBL().SnapshotServed {
		t.Errorf("Degraded = %+v, the last Update's snapshot served %t; want the DNSBL named and false: the blocking is not of the last Update", st, f.DNSBL().SnapshotServed)
	}
	writeBlocking(t, path, "third.example")
	if err := f.Reload(nil); err != nil || !blockedBy(t, f, "third.example") || len(f.Degraded()) != 0 {
		t.Errorf("after the next Update: %v, third.example blocked %t, Degraded %+v", err, blockedBy(t, f, "third.example"), f.Degraded())
	}
}

// The snapshot a build replaces is kept only if it verifies: a damaged one must not take the place of a good one.
func TestADamagedSnapshotNeverReplacesThePreviousOne(t *testing.T) {
	path := twoGenerations(t)
	damage(t, path)
	writeBlocking(t, path, "third.example")
	damage(t, path)
	if f := openSnapshot(t, path); !blockedBy(t, f, "first.example") {
		t.Error("first.example is not blocked: the damaged snapshot replaced the previous one")
	}
}

func TestWithNoSnapshotThatLoadsClientsGetSERVFAILAndTheFirewallResolves(t *testing.T) {
	path := twoGenerations(t)
	damage(t, path)
	damage(t, path+previousSuffix)
	f := openSnapshot(t, path)
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeServerFailure || asked {
		t.Errorf("a client gets %v, upstream asked %t; want SERVFAIL and no upstream query", rcode, asked)
	}
	for _, self := range []string{"127.0.0.1", "::1"} { // the next Update downloads the feeds through pfB-DNS
		if rcode, asked := rcodeFor(t, f, self, "feeds.example"); rcode != dnsmessage.RCodeSuccess || !asked {
			t.Errorf("the firewall itself (%s) gets %v, upstream asked %t; want its query forwarded", self, rcode, asked)
		}
	}
	for _, transport := range []string{"DoT", "DoH", "DoQ"} { // a proxy on the firewall passes on what clients ask
		if rcode, asked := rcodeOver(t, f, transport, "127.0.0.1", "other.example"); rcode != dnsmessage.RCodeServerFailure || asked {
			t.Errorf("%s over loopback gets %v, upstream asked %t; want SERVFAIL and no upstream query", transport, rcode, asked)
		}
	}
	writeBlocking(t, path, "third.example")
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeSuccess || !asked {
		t.Errorf("after the next Update a client gets %v, upstream asked %t; want an answer", rcode, asked)
	}
}

// Before the first Update there never was a snapshot, so nothing was blocked: DNS works, as the Update needs it.
func TestBeforeTheFirstSnapshotClientsAreAnswered(t *testing.T) {
	f := openSnapshot(t, filepath.Join(t.TempDir(), "dnsbl.snapshot"))
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeSuccess || !asked {
		t.Errorf("a client gets %v, upstream asked %t; want its query forwarded", rcode, asked)
	}
}

// The first snapshot is loaded by a reload: one that does not load must not leave the clients of a box with DNSBL unfiltered.
func TestAFirstSnapshotThatDoesNotLoadHasClientsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	f := openSnapshot(t, path)
	writeBlocking(t, path, "first.example")
	damage(t, path)
	if err := f.Reload(nil); err == nil || f.DNSBL().Problem == "" {
		t.Errorf("Reload = %v, problem %q; want both to name the damaged snapshot", err, f.DNSBL().Problem)
	}
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeServerFailure || asked {
		t.Errorf("a client gets %v, upstream asked %t; want SERVFAIL and no upstream query", rcode, asked)
	}
}

// A reload while clients are refused takes the previous snapshot, as a start does, and does not call it the last Update's.
func TestAReloadWhileClientsAreRefusedTakesThePreviousSnapshot(t *testing.T) {
	path := twoGenerations(t)
	good, err := os.ReadFile(path + previousSuffix)
	if err != nil {
		t.Fatal(err)
	}
	damage(t, path)
	damage(t, path+previousSuffix)
	f := openSnapshot(t, path)
	if err := os.WriteFile(path+previousSuffix, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(nil); err != nil || !blockedBy(t, f, "first.example") || f.DNSBL().SnapshotServed {
		t.Errorf("Reload = %v, first.example blocked %t, the last Update's snapshot served %t; want the previous one served", err, blockedBy(t, f, "first.example"), f.DNSBL().SnapshotServed)
	}
}

// Clients that are refused are not answered unfiltered because the damaged files are gone.
func TestClientsStayRefusedWhenTheDamagedSnapshotsAreGone(t *testing.T) {
	path := twoGenerations(t)
	damage(t, path)
	damage(t, path+previousSuffix)
	f := openSnapshot(t, path)
	if err := RemoveSnapshot(path); err != nil {
		t.Fatal(err)
	}
	_ = f.Reload(nil)
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeServerFailure || asked {
		t.Errorf("a client gets %v, upstream asked %t; want SERVFAIL and no upstream query", rcode, asked)
	}
}

// Without its settings the decider cannot know that DNSBL is off, so it answers no client unfiltered.
func TestSettingsThatDoNotReadHaveClientsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "first.example")
	f := openOn(t, path, map[string]any{}, map[string]any{})
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "first.example"); rcode != dnsmessage.RCodeServerFailure || asked {
		t.Errorf("a client gets %v, upstream asked %t; want SERVFAIL and no upstream query", rcode, asked)
	}
}

// endsCore has each load of path end Core, twice.
func endsCore(t *testing.T, path string) {
	t.Helper()
	loadSnapshot = func(string) (*snapshot, error) { panic("Core ends here") }
	defer func() { loadSnapshot = loadSnapshotFile }()
	for range 2 {
		func() {
			defer func() { _ = recover() }()
			_, _ = loadCounted(path)
		}()
	}
}

// A snapshot can verify and still end Core each time it loads, for lack of memory: after two loads of it that never ended, the
// previous one is served.
func TestASnapshotThatEndsCoreWhileItLoadsIsReplacedByThePreviousOne(t *testing.T) {
	path := twoGenerations(t)
	endsCore(t, path)
	if f := openSnapshot(t, path); !blockedBy(t, f, "first.example") || blockedBy(t, f, "second.example") {
		t.Error("want the previous snapshot served")
	}
	writeBlocking(t, path, "third.example")
	if f := openSnapshot(t, path); !blockedBy(t, f, "third.example") {
		t.Error("the next Update's snapshot is not tried")
	}
	damage(t, path)
	if f := openSnapshot(t, path); !blockedBy(t, f, "first.example") {
		t.Error("first.example is not blocked: the snapshot that ended Core replaced the previous one")
	}
}

// The previous snapshot can end Core as well: it is not tried without end either.
func TestAPreviousSnapshotThatEndsCoreIsNotTriedForEver(t *testing.T) {
	path := twoGenerations(t)
	endsCore(t, path)
	endsCore(t, path+previousSuffix)
	f := openSnapshot(t, path)
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeServerFailure || asked {
		t.Errorf("a client gets %v, upstream asked %t; want SERVFAIL and no upstream query", rcode, asked)
	}
	if err := RemoveSnapshot(path); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(path + "*"); len(left) != 0 {
		t.Errorf("RemoveSnapshot left %q", left)
	}
}

// A changed setting starts the decider again while the load of the one before still runs: that is no load that ended Core.
// In v4, .loading remains after loadCounted returns until background digest verification of a served file ends.
func TestLoadsThatOverlapAreNotTakenForACrash(t *testing.T) {
	path := twoGenerations(t)
	entered, release := make(chan struct{}, 3), make(chan struct{})
	loadSnapshot = func(p string) (*snapshot, error) {
		entered <- struct{}{}
		<-release
		return loadSnapshotFile(p)
	}
	t.Cleanup(func() { loadSnapshot = loadSnapshotFile })
	type loadResult struct {
		s   *snapshot
		err error
	}
	results := make(chan loadResult, 3)
	started := 0
	for range 3 {
		go func() {
			s, err := loadCounted(path)
			results <- loadResult{s, err}
		}()
		select {
		case <-entered:
			started++
		case res := <-results:
			if res.s != nil {
				res.s.backing.release()
			}
			t.Errorf("a load was refused: %v", res.err)
		}
	}
	if _, err := os.Stat(path + loadingSuffix); err != nil {
		t.Errorf("no mark while the loads run: %v", err)
	}
	close(release)
	for range started {
		res := <-results
		if res.s != nil {
			res.s.backing.release()
		}
		if res.err != nil {
			t.Error(res.err)
		}
	}
	if n, unusable, _, err := loadingMark(path); err != nil || n != 1 || unusable != "" {
		t.Errorf("after overlapping loadCounted: n=%d unusable=%q err=%v, want n=1 unusable=\"\" (mark stays until verification ends)", n, unusable, err)
	}
	clearLoadingMark(path)
	f := openSnapshot(t, path)
	f.module.verifyWG.Wait()
	if _, err := os.Stat(path + loadingSuffix); err == nil {
		t.Error("the mark is still there after background verification of the served file ended")
	}
}

// One load that never ended can be a stop of Core or a power cut.
func TestASnapshotIsTriedAgainAfterOneLoadThatNeverEnded(t *testing.T) {
	path := twoGenerations(t)
	loadSnapshot = func(string) (*snapshot, error) { panic("Core ends here") }
	t.Cleanup(func() { loadSnapshot = loadSnapshotFile })
	func() {
		defer func() { _ = recover() }()
		m := &pfbUnbound{}
		m.overlay.path, m.overlay.logf = path, t.Logf
		_ = m.loadBase(&m.overlay)
	}()
	loadSnapshot = loadSnapshotFile
	for range 3 { // a load that ends clears the count
		if f := openSnapshot(t, path); !blockedBy(t, f, "second.example") {
			t.Fatal("want the current snapshot served")
		}
	}
}
