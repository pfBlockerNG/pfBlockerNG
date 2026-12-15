package dns

import (
	"net"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// Scenario (#4584): a DNSBL Control command sent while the decider boots is in effect for a query that waited for that boot.
// Given pfB-DNS booting, DNSBL Control turned on since that boot began, and a query for a listed name already on its socket,
// When DNSBLDisable is accepted, held, and the boot then ends,
// Then that query, the first answered, is not blocked; and a later command is live.
func TestAControlCommandDuringTheBootIsInEffectForTheQueryWaitingForIt(t *testing.T) {
	dir := t.TempDir()
	writeModuleDir(t, dir)
	r := newApplyRig(t)
	r.g.settings = func() (dns, policy map[string]any) {
		dns, policy = coretest.Settings()
		dns["control"] = true
		return dns, policy
	}
	r.hold = true
	r.g.paths.StatsDir = dir
	gated := r.g.seams.open
	r.g.seams.open = func(opts decider.Options) (frontend, error) {
		opts.Snapshot = dir + "/dnsbl.snapshot"
		opts.DNS, opts.Policy = coretest.Settings() // DNSBL Control off
		fe, err := openDecider(opts)
		if _, gateErr := gated(opts); gateErr != nil { // the decider is loaded: the boot now waits for the test
			return nil, gateErr
		}
		return fe, err
	}
	r.g.Apply(testConfig(newFakeUpstream(t).addr))
	gate := r.held(t, "the boot")
	r.binder.mu.Lock()
	addr := r.binder.held[0].Addr
	r.binder.mu.Unlock()
	c, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ask := func() string {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(watchdog))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("STUCK/ENVIRONMENT: no answer: %v\n%s", err, r.logs.text())
		}
		return answerA(t, buf[:n])
	}
	query := buildQuery(t, 0x4584, blockedName, true)
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}

	if applied, live, msg, err := r.g.Control("disable"); !applied || live || err != nil {
		t.Fatalf("disable during the boot = (%t, live %t, %q, %v), want it accepted and not live", applied, live, msg, err)
	}
	close(gate)
	if got := ask(); got == nullAnswer {
		t.Error("the query that waited for the boot was blocked: the command was not in effect")
	}

	if applied, live, msg, err := r.g.Control("enable"); !applied || !live || err != nil {
		t.Fatalf("enable while serving = (%t, live %t, %q, %v), want it live", applied, live, msg, err)
	}
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	if got := ask(); got != nullAnswer {
		t.Errorf("after the enable: A %q, want %s", got, nullAnswer)
	}
}
