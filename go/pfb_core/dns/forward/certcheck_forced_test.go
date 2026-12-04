package forward

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Scenario (#4410): the save-time check of a server whose row forces a transport (Encrypted (DoQ), (DoH) or (DoT)) reports a
// failed handshake as that transport failing, so the user sees whether the forced transport works; Encrypted (Auto) that reaches
// nothing stays "not checked".
func TestAForcedTransportThatFailsItsHandshakeIsReportedAsFailing(t *testing.T) {
	cert, pool := certFor(t, []string{"dns.test"})
	dot := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), dotOnly(t, cert))
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	gone := netip.MustParseAddrPort(l.Addr().String())
	_ = l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	got := CheckCertificates(ctx, []Server{
		{Transport: DoQ, Addr: dot, Host: "dns.test"},
		{Transport: DoH, Addr: dot, Host: "dns.test"},
		{Transport: DoT, Addr: gone, Host: "dns.test"},
		{Transport: Auto, Addr: gone, Host: "dns.test"},
		{Transport: DoT, Addr: dot, Host: "dns.test"},
	}, nil, &tls.Config{RootCAs: pool}, time.Second)
	if len(got) != 5 {
		t.Fatalf("%d results for five servers", len(got))
	}
	for i, want := range []Transport{DoQ, DoH, DoT} {
		if r := got[i]; r.Checked || !r.Failed || r.Transport != want || r.Reason == "" {
			t.Errorf("forced %s: %+v; want the %s handshake reported as failing, with why", want, r, want)
		}
	}
	if r := got[3]; r.Checked || r.Failed || r.Transport != "" {
		t.Errorf("Encrypted (Auto) reaching nothing: %+v; want not checked, not failing", r)
	}
	if r := got[4]; !r.Checked || r.Failed || r.Transport != DoT || !r.HostCovered {
		t.Errorf("forced DoT that answers: %+v; want checked over DoT, not failing", r)
	}
}
