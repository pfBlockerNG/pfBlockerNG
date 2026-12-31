package forward

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// checkOne is the check of s alone, at the bootstrap boot (none: nil), trusting pool. Its one limit is the hang guard, so that no
// expected answer depends on how fast the host is (#6512).
func checkOne(t *testing.T, s Server, boot []netip.AddrPort, conf *tls.Config) ServerCheck {
	t.Helper()
	return checkOneFor(t, watchdog, s, boot, conf)
}

// checkOneFor is for the servers that never answer: the check ends at the limit.
func checkOneFor(t *testing.T, limit time.Duration, s Server, boot []netip.AddrPort, conf *tls.Config) ServerCheck {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	got := CheckServers(ctx, []Server{s}, boot, conf, limit)
	if len(got) != 1 {
		t.Fatalf("%d results for one server", len(got))
	}
	return got[0]
}

// Scenario (#4410, owner 2026-12-04): the check asks each encrypted server a real query (. IN NS) the way the forwarder asks it,
// certificate verified as the forwarder verifies it, and says per address whether it works: over which transport, or why not.
func TestTheCheckAsksAVerifiedQueryAndSaysPerAddressWhetherItWorks(t *testing.T) {
	answers := &plainServer{}
	answers.answer(aRecord("192.0.2.35", 60))
	cert, pool := certFor(t, []string{"dns.test"})
	dot := serveDoT(t, cert, answers)
	trusted := &tls.Config{RootCAs: pool}

	t.Run("a trusted certificate for the host", func(t *testing.T) {
		c := checkOne(t, Server{Transport: DoT, Addr: dot, Host: "dns.test"}, nil, trusted)
		if len(c.Addresses) != 1 || !c.Addresses[0].Works || c.Addresses[0].Transport != DoT || c.Addresses[0].Address != "127.0.0.1" ||
			c.Addresses[0].Rcode != "" {
			t.Errorf("%+v; want 127.0.0.1 working over DoT", c)
		}
	})

	t.Run("a certificate for another name", func(t *testing.T) {
		c := checkOne(t, Server{Transport: DoT, Addr: dot, Host: "other.test"}, nil, trusted)
		if len(c.Addresses) != 1 || c.Addresses[0].Works || !strings.Contains(c.Addresses[0].Reason, "x509: certificate is valid for dns.test, not other.test") {
			t.Errorf("%+v; want it not working, with Go's x509 reason", c)
		}
	})

	t.Run("an untrusted certificate", func(t *testing.T) {
		_, other := certFor(t, []string{"dns.test"})
		c := checkOne(t, Server{Transport: DoT, Addr: dot, Host: "dns.test"}, nil, &tls.Config{RootCAs: other})
		if len(c.Addresses) != 1 || c.Addresses[0].Works || !strings.Contains(c.Addresses[0].Reason, "x509: certificate signed by unknown authority") {
			t.Errorf("%+v; want it not working: unknown authority", c)
		}
	})

	t.Run("a forced transport the server does not speak", func(t *testing.T) {
		c := checkOneFor(t, time.Second, Server{Transport: DoQ, Addr: dot, Host: "dns.test"}, nil, trusted)
		if len(c.Addresses) != 1 || c.Addresses[0].Works || !strings.HasPrefix(c.Addresses[0].Reason, "doq: ") {
			t.Errorf("%+v; want DoQ not working, with its reason", c)
		}
	})

	t.Run("Auto reports the transport that answered", func(t *testing.T) {
		doq := serveDoQ(t, cert, answers, nil, false)
		c := checkOne(t, Server{Transport: Auto, Addr: doq, Host: "dns.test"}, nil, trusted)
		if len(c.Addresses) != 1 || !c.Addresses[0].Works || c.Addresses[0].Transport != DoQ {
			t.Errorf("%+v; want it working over DoQ", c)
		}
	})

	t.Run("NXDOMAIN still works, and says so; REFUSED does not", func(t *testing.T) {
		for rcode, works := range map[dnsmessage.RCode]bool{dnsmessage.RCodeNameError: true, dnsmessage.RCodeRefused: false, dnsmessage.RCodeServerFailure: false} {
			answers := &plainServer{}
			answers.answer(rcodeOnly(rcode, false, 0, 0))
			c := checkOne(t, Server{Transport: DoT, Addr: serveDoT(t, cert, answers), Host: "dns.test"}, nil, trusted)
			name := map[dnsmessage.RCode]string{dnsmessage.RCodeNameError: "NXDOMAIN", dnsmessage.RCodeRefused: "REFUSED", dnsmessage.RCodeServerFailure: "SERVFAIL"}[rcode]
			if len(c.Addresses) != 1 || c.Addresses[0].Works != works || c.Addresses[0].Rcode != name || !works && c.Addresses[0].Reason != name {
				t.Errorf("%s: %+v; want works %t, its RCODE named, the reason when it does not", name, c, works)
			}
		}
	})

	t.Run("a Normal server is asked in plain DNS", func(t *testing.T) {
		plain := newPlainServer(t, aRecord("192.0.2.35", 60))
		c := checkOne(t, Server{Transport: UDP, Addr: plain.addr}, nil, trusted)
		if len(c.Addresses) != 1 || !c.Addresses[0].Works || c.Addresses[0].Transport != UDP {
			t.Errorf("%+v; want it working in plain DNS", c)
		}
	})

	t.Run("Auto that reaches nothing gives each transport's reason on a line of its own", func(t *testing.T) {
		c := checkOneFor(t, time.Second, Server{Transport: Auto, Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), dotOnly(t, cert)), Host: "other.test"}, nil, trusted)
		if len(c.Addresses) != 1 || c.Addresses[0].Works || len(strings.Split(c.Addresses[0].Reason, "\n")) != 4 {
			t.Errorf("%+v; want four lines, one per transport", c)
		}
	})

	t.Run("a host is checked at each address the bootstrap resolved", func(t *testing.T) {
		boot := newPlainServer(t, twoAddresses) // DoT answers at 127.0.0.1 only
		c := checkOne(t, Server{Transport: DoT, Addr: netip.AddrPortFrom(netip.Addr{}, dot.Port()), Host: "dns.test"},
			[]netip.AddrPort{boot.addr}, trusted)
		if len(c.Addresses) != 2 || c.Addresses[0].Address != "127.0.0.1" || !c.Addresses[0].Works || c.Addresses[1].Address != "127.0.0.2" ||
			c.Addresses[1].Works || c.Addresses[1].Reason == "" || c.Reason != "" {
			t.Errorf("%+v; want 127.0.0.1 working, 127.0.0.2 not, with why", c)
		}
	})

	t.Run("a host the bootstrap does not resolve is not checked", func(t *testing.T) {
		boot := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
			return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
		})
		c := checkOne(t, Server{Transport: DoT, Host: "dns.test"}, []netip.AddrPort{boot.addr}, trusted)
		if len(c.Addresses) != 0 || c.Reason == "" {
			t.Errorf("%+v; want not checked, with why", c)
		}
		// issue #6462: with a code for a program that shows its own text
		if got, _ := json.Marshal(c); !strings.Contains(string(got), `"reason":"the bootstrap servers did not resolve dns.test","reasonCode":"bootstrap_unresolved","reasonParams":{"host":"dns.test"}`) {
			t.Errorf("%s; want the reason's code and its host", got)
		}
	})
}
