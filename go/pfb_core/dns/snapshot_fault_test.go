// Issue #6885: a mapped-page I/O fault (SIGBUS) during lookup converts via debug.SetPanicOnFault(true) into a
// recoverable panic in decideSafely, answers SERVFAIL, and leaves the faulty snapshot for .previous.
package dns

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestV4MappedPageFaultRecoversInDecideSafelyAndLeavesFaultySnapshot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("truncating an open mapped file to induce SIGBUS is POSIX-specific")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsbl.snapshot")
	dnsCfg, policyCfg := coretest.Settings()

	writeGen := func(name string) {
		t.Helper()
		set := dnsbl.Set{
			BuiltinLogFlag: "1",
			Feeds: []dnsbl.Feed{{
				Name:       "Feed",
				Group:      "DNSBL_Feed",
				Mode:       "deny",
				Provenance: "feed",
				LogFlag:    "1",
				Rows:       []string{name},
			}},
		}
		if _, err := decider.WriteSnapshot(path, set, dnsCfg, policyCfg); err != nil {
			t.Fatalf("WriteSnapshot(%s): %v", name, err)
		}
	}
	writeGen("first.example")
	writeGen("second.example")

	f, err := decider.Open(decider.Options{
		StatsDir: t.TempDir(),
		LogDir:   t.TempDir(),
		Snapshot: path,
		DNS:      dnsCfg,
		Policy:   policyCfg,
	})
	if err != nil {
		t.Fatalf("decider.Open: %v", err)
	}
	t.Cleanup(f.Close)

	g := &gateway{
		now:  time.Now,
		logf: func(string, ...any) {},
	}
	queryWire := func(name string) []byte {
		t.Helper()
		q := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		w, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	fwd := func(w []byte) []byte {
		r := append([]byte(nil), w...)
		r[2] |= 0x80
		return r
	}
	ask := func(name string) dnsmessage.Message {
		t.Helper()
		reply := g.decideSafely(f.Resolve, queryWire(name), "192.0.2.7", fwd, "UDP", "192.0.2.53", "")
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil {
			t.Fatalf("unpack reply for %s: %v", name, err)
		}
		return m
	}

	// Confirm the active snapshot blocks second.example before faulting.
	if m := ask("second.example"); m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) == 0 {
		t.Fatalf("before fault: second.example got rcode=%v answers=%d, want blocked", m.RCode, len(m.Answers))
	}

	// Truncating the mapped backing file to 0 bytes forces a real kernel SIGBUS on the next uncached Vellum lookup.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("Truncate: %v", err)
	}

	// Query an uncached name so lookup touches the mapped Vellum index and faults.
	if m := ask("fault-trigger.example"); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("faulting query got rcode=%v, want SERVFAIL recovered from SIGBUS", m.RCode)
	}

	// After leaving the faulty snapshot, Core must serve .previous (first.example blocked, SnapshotServed=false).
	if m := ask("first.example"); m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) == 0 {
		t.Fatalf("after fault fallback: first.example got rcode=%v answers=%d, want blocked by .previous", m.RCode, len(m.Answers))
	}
	if st := f.DNSBL(); st.SnapshotServed || st.Problem == "" {
		t.Errorf("DNSBL status after fault: SnapshotServed=%t Problem=%q, want false and non-empty",
			st.SnapshotServed, st.Problem)
	}
}
