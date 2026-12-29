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
	b[len(b)/2] ^= 1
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
	}, "UDP", "192.0.2.53", "")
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
	if st := f.Degraded(); len(st) != 1 || st[0].Part != partDNSBL {
		t.Errorf("Degraded = %+v, want the DNSBL named: the blocking is not of the last Update", st)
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

// A snapshot can verify and still end Core each time it loads, for lack of memory: after two loads of it that never ended, the
// previous one is served.
func TestASnapshotThatEndsCoreWhileItLoadsIsReplacedByThePreviousOne(t *testing.T) {
	path := twoGenerations(t)
	loadSnapshot = func(string) (*snapshot, error) { panic("Core ends here") }
	t.Cleanup(func() { loadSnapshot = loadSnapshotFile })
	for range 2 {
		func() {
			defer func() { _ = recover() }()
			m := &pfbUnbound{}
			m.overlay.path, m.overlay.logf = path, t.Logf
			_ = m.loadBase(&m.overlay)
		}()
	}
	loadSnapshot = loadSnapshotFile
	if f := openSnapshot(t, path); !blockedBy(t, f, "first.example") || blockedBy(t, f, "second.example") {
		t.Error("want the previous snapshot served")
	}
	writeBlocking(t, path, "third.example")
	if f := openSnapshot(t, path); !blockedBy(t, f, "third.example") {
		t.Error("the next Update's snapshot is not tried")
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
