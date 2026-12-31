package forward

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Scenario (#4414 round 4): an Encrypted (Auto) server that answers over DoT alone works, and its reason stays empty: the
// transports tried before DoT are no reason once one answered.
func TestAWorkingAddressCarriesNoReasonFromTheTransportsThatFailedBefore(t *testing.T) {
	t.Parallel() // it waits out a transport that never answers
	answers := &plainServer{}
	answers.answer(aRecord("192.0.2.35", 60))
	cert, pool := certFor(t, []string{"dns.test"})
	c := checkOne(t, Server{Transport: Auto, Addr: serveDoT(t, cert, answers), Host: "dns.test"}, nil, &tls.Config{RootCAs: pool})
	if len(c.Addresses) != 1 || !c.Addresses[0].Works || c.Addresses[0].Transport != DoT || c.Addresses[0].Reason != "" {
		t.Errorf("%+v; want it working over DoT, with no reason", c)
	}
}

// Scenario (#4414 round 4): when the check's bound runs out while the bootstrap is still resolving a host, the row says the check
// timed out, not that the bootstrap did not resolve the host.
func TestAHostStillResolvingWhenTheCheckRunsOutSaysTheCheckTimedOut(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	asked := make(chan struct{})
	go func() { // the bootstrap server answers the A query NXDOMAIN, reads the AAAA one and never answers it
		b := make([]byte, 512)
		n, from, err := silent.ReadFrom(b)
		if err != nil {
			return
		}
		b[2], b[3] = b[2]|0x80, b[3]&0xf0|3
		if _, err := silent.WriteTo(b[:n], from); err != nil {
			return
		}
		if _, _, err := silent.ReadFrom(b); err == nil {
			close(asked)
		}
	}()
	ctx := newCutCtx()
	var cut sync.Once
	end := func() { cut.Do(func() { close(ctx.done) }) }
	got := make(chan []ServerCheck, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		got <- CheckServers(ctx, []Server{{Transport: DoT, Host: "dns.test"}}, []netip.AddrPort{netip.MustParseAddrPort(silent.LocalAddr().String())},
			nil, watchdog)
	}()
	t.Cleanup(func() { end(); <-finished }) // the check is reaped on every exit, a failed one included
	select {
	case <-asked:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the bootstrap server was never asked")
	}
	end() // the check's bound runs out while the bootstrap waits for its last answer
	select {
	case checks := <-got:
		if len(checks) != 1 || len(checks[0].Addresses) != 0 || !strings.Contains(checks[0].Reason, "timed out") {
			t.Errorf("%+v; want no address, the check timed out", checks)
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK: the check did not end when its bound ran out")
	}
}

// passedCtx is a context whose deadline has passed but whose own timer has not yet fired: a read deadline set at it runs out first.
type passedCtx struct{ context.Context }

func (passedCtx) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

// Scenario (#4414 round 4): the bootstrap's read deadline, at the check's, runs out before the check's own timer says so; the row
// still says the check timed out.
func TestABootstrapReadDeadlineRunningOutBeforeTheChecksTimerSaysTheCheckTimedOut(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	got := CheckServers(passedCtx{context.Background()}, []Server{{Transport: DoT, Host: "dns.test"}},
		[]netip.AddrPort{netip.MustParseAddrPort(silent.LocalAddr().String())}, nil, watchdog)
	if len(got) != 1 || len(got[0].Addresses) != 0 || !strings.Contains(got[0].Reason, "timed out") {
		t.Errorf("%+v; want no address, the check timed out", got)
	}
	// issue #6462: a code of its own, not that of a host that does not resolve
	if body, _ := json.Marshal(got); !strings.Contains(string(body), `"reason":"the check timed out before the bootstrap servers resolved dns.test","reasonCode":"bootstrap_timeout","reasonParams":{"host":"dns.test"}`) {
		t.Errorf("%s; want the reason's code and its host", body)
	}
}

// Scenario (#4414 round 4): a DoH server given by host and port alone names its port.
func TestAServerGivenByHostAndDoHPortNamesThePort(t *testing.T) {
	for tr, want := range map[Transport]string{Auto: "auto://dns.example:8443", DoH: "doh://dns.example:8443"} {
		if got := (Server{Transport: tr, Host: "dns.example", DoHPort: 8443}).String(); got != want {
			t.Errorf("%s: %q, want %q", tr, got, want)
		}
	}
	if got := (Server{Transport: DoT, Host: "dns.example"}).String(); got != "dot://dns.example" {
		t.Errorf("DoT: %q, want dot://dns.example", got)
	}
}
