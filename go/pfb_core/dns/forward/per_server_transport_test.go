package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// Scenario (#4410): each server row has its own transport. Encrypted (Auto) asks DoQ, DoH over HTTP/3, DoH over HTTP/2, then DoT;
// Encrypted (DoH) asks DoH over HTTP/3, then over HTTP/2; Encrypted (DoQ) and Encrypted (DoT) ask only theirs. None asks in plain
// DNS, and a server never tries another row's transports.
func TestEachServerIsAskedOnlyOverItsOwnTransports(t *testing.T) {
	for transport, want := range map[Transport][]Transport{
		"auto": {"doq", "doh3", "doh2", "dot"},
		"doh":  {"doh3", "doh2"},
		"doq":  {"doq"},
		"dot":  {"dot"},
	} {
		t.Run(string(transport), func(t *testing.T) {
			f := newFakeTransports()
			r := fakeRouter(t, f, Server{Transport: transport, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
			if answered(t, r) {
				t.Fatal("answered although no transport answers")
			}
			if !slices.Equal(f.dialed, want) {
				t.Errorf("asked over %v, want %v in that order", f.dialed, want)
			}
		})
	}
}

// Scenario (#4410): Encrypted (DoH) keeps whichever HTTP version answered: once HTTP/2 answered, the next query asks it alone.
func TestEncryptedDoHSticksToTheHTTPVersionThatAnswered(t *testing.T) {
	f := newFakeTransports("doh2")
	r := fakeRouter(t, f, Server{Transport: "doh", Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
	for i := range 2 {
		if !answered(t, r) {
			t.Fatalf("query %d was not answered over DoH over HTTP/2", i+1)
		}
	}
	if f.count("doh3") != 1 || f.count("doh2") != 2 {
		t.Errorf("DoH3 asked %d times, DoH2 %d; want DoH3 once, then DoH2 for both queries", f.count("doh3"), f.count("doh2"))
	}
}

// Scenario (#4410): the certificate check reads a server's certificate only over that server's own transports: an Encrypted
// (DoQ) server is not checked through a DoT listener at its address, while an Encrypted (DoT) one is.
func TestTheCertificateCheckUsesTheServersOwnTransports(t *testing.T) {
	cert, pool := certFor(t, []string{"dns.test"})
	port := dotOnly(t, cert)
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	got := CheckCertificates(ctx, []Server{{Transport: "doq", Addr: at, Host: "dns.test"}, {Transport: "dot", Addr: at, Host: "dns.test"}},
		nil, &tls.Config{RootCAs: pool}, time.Second)
	if len(got) != 2 {
		t.Fatalf("%d results for two servers", len(got))
	}
	if got[0].Checked {
		t.Errorf("Encrypted (DoQ): %+v; want not checked: only a DoT listener is there", got[0])
	}
	if !got[1].Checked || got[1].Transport != "dot" || !got[1].HostCovered {
		t.Errorf("Encrypted (DoT): %+v; want checked over DoT, the host covered", got[1])
	}
}
