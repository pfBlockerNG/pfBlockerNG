package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"testing"
	"time"
)

// Scenario (#4410): a DoH result names the HTTP version that answered, for Encrypted (DoH) and Encrypted (Auto) alike: the upstream
// state's transport is DoH3 or DoH2, never DoH.
func TestTheUpstreamStateNamesTheDoHVersionThatAnswered(t *testing.T) {
	for _, c := range []struct {
		row       Transport
		answering Transport
	}{{DoH, DoH3}, {DoH, DoH2}, {Auto, DoH3}, {Auto, DoH2}} {
		f := newFakeTransports(c.answering)
		r := fakeRouter(t, f, Server{Transport: c.row, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
		if !answered(t, r) {
			t.Fatalf("%s: not answered over %s", c.row, c.answering)
		}
		if got := r.State().Routes[0].Servers[0].Transport; got != c.answering {
			t.Errorf("%s answered over %s: the state shows %q, want %q", c.row, c.answering, got, c.answering)
		}
	}
}

// Scenario (#4410): the save-time check names the DoH version that answered, for Encrypted (DoH) and Encrypted (Auto).
func TestTheCertificateCheckNamesTheDoHVersionThatAnswered(t *testing.T) {
	cert, pool := certFor(t, []string{"dns.test"})
	s := &plainServer{}
	s.answer(aRecord("192.0.2.35", 60))
	at := serveDoH2(t, cert, s)
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	for _, row := range []Transport{DoH, Auto} {
		srv := Server{Transport: row, Addr: netip.AddrPortFrom(at.Addr(), 0), Host: "dns.test", DoHPort: at.Port()}
		got := CheckCertificates(ctx, []Server{srv}, nil, &tls.Config{RootCAs: pool}, time.Second)
		if len(got) != 1 || len(got[0].Addresses) != 1 || !got[0].Addresses[0].Works || got[0].Addresses[0].Transport != DoH2 {
			t.Errorf("%s against an HTTP/2-only DoH server: %+v; want it working over %q", row, got, DoH2)
		}
	}
}
