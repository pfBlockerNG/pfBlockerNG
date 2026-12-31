package dns

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6640): what pfB-DNS answers itself is in the DNS Reply log
// GIVEN a server with DNSBL, DNS Reply Logging, a local record, a DNS name and DDR on
// WHEN a client and the firewall itself ask for those over UDP and TCP, and for a name that Unbound answers
// THEN each reply has one row with the columns of any other reply and the type local, or resolver for the firewall's own, and what the
// ACL refuses has none.
func TestWhatPfBDNSAnswersItselfHasADNSReplyRow(t *testing.T) {
	rows := make(chan []string, 64)
	r := newTraceRig(t, func(r *traceRig) {
		r.rows = func(_ string, columns []string) { rows <- columns }
	})
	r.g.SetACL(aclRows(t, "access-control: 127.0.0.0/8 allow\naccess-control: 127.0.0.3/32 refuse"))
	var addr netip.AddrPort
	for key := range r.g.srv.view.listeners.served {
		addr = netip.MustParseAddrPort(strings.TrimPrefix(key, "udp+tcp "))
	}
	for _, network := range []string{"udp", "tcp"} {
		askFrom(t, network, "127.0.0.3", addr, "nas.example", dnsmessage.TypeA) // a row of it would be the next one read below
		for client, kind := range map[string]string{"127.0.0.2": "local", "127.0.0.1": "resolver"} {
			for _, q := range []struct {
				name        string
				qtype       dnsmessage.Type
				asked, addr string // the type and the address in the row
			}{
				{"nas.example", dnsmessage.TypeA, "A", "192.0.2.77"},
				{"nas.example", dnsmessage.TypeAAAA, "AAAA", "SOA"}, // no address of that family, as for any other name
				{"fw.example", dnsmessage.TypeA, "A", "192.0.2.53"},
				{"_dns.resolver.arpa", dnsmessage.Type(64), "SVCB", ""},
				{"other.example", dnsmessage.TypeA, "A", "203.0.113.9"},
			} {
				kind := kind
				if q.name == "other.example" && kind == "local" {
					kind = "reply"
				}
				askFrom(t, network, client, addr, q.name, q.qtype)
				select {
				case row := <-rows:
					got := []string{row[0], row[2], row[3], row[6], row[7], row[10], row[11]}
					want := []string{"DNS-reply", kind, q.asked, q.name, client, strings.ToUpper(network), "127.0.0.1"}
					if !slices.Equal(got, want) || q.addr != "" && row[8] != q.addr {
						t.Errorf("%s from %s for %s %s: row %q, want %q and the address %q", network, client, q.name, q.asked, row, want, q.addr)
					}
				case <-time.After(watchdog):
					t.Errorf("%s from %s for %s %s: no row", network, client, q.name, q.asked)
				}
				if len(rows) != 0 {
					t.Errorf("%s from %s for %s %s: a second row %q", network, client, q.name, q.asked, <-rows)
				}
			}
		}
	}
}

// askFrom is the reply of addr to client for a name.
func askFrom(t *testing.T, network, client string, addr netip.AddrPort, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	wire := ddrQuery(t, 9, name+".", qtype, 0)
	d := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(client)}, Timeout: watchdog}
	if network == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(client)}
	}
	c, err := d.Dial(network, addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if network == "tcp" {
		tcpSend(t, c, wire)
		return tcpReply(t, c)
	}
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	return udpReply(t, c.(*net.UDPConn))
}

// Scenario (#6640): an answer of pfB-DNS's own is logged under the transport and the listener it came by
// GIVEN a gateway with a local record and named interfaces, a decider that fails on the first answer it is told of
// WHEN a client asks for the record over UDP, on a socket for all addresses, DoT, DoH and DoQ
// THEN the decider is told of each answer once, and a failure of it costs no client its reply.
func TestAnOwnAnswerIsLoggedUnderItsTransport(t *testing.T) {
	for want, ask := range map[string]func(*testing.T, *rig, tlsMaterial) []byte{
		"UDP": func(t *testing.T, r *rig, _ tlsMaterial) []byte {
			l, err := bindPlain("0.0.0.0", 0)
			if err != nil {
				t.Fatal(err)
			}
			r.g.serve(l)
			return askFrom(t, "udp", clientAllowed, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), l.addr().Port()), "nas.example", dnsmessage.TypeA)
		},
		"DoT": func(t *testing.T, r *rig, m tlsMaterial) []byte {
			c := dialDoT(t, r.serveDoT(m), m, clientAllowed)
			tcpSend(t, c, buildQuery(t, 7, "nas.example.", true))
			return tcpReply(t, c)
		},
		"DoH": func(t *testing.T, r *rig, m tlsMaterial) []byte {
			c := newDoHClient(t, r.serveDoH(m), m, dohOptions{source: clientAllowed})
			resp, err := c.http.Do(c.get(dnsParam(buildQuery(t, 0, "nas.example.", true))))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			return body
		},
		"DoQ": func(t *testing.T, r *rig, m tlsMaterial) []byte {
			return dialDoQ(t, r.serveDoQ(m), m, clientAllowed).query(doqQuery(t, "nas.example."))
		},
	} {
		t.Run(want, func(t *testing.T) {
			told := make(chan []string, 8)
			r := newRig(t, rigConfig{acl: aclMixed, beforeServe: func(g *gateway) {
				g.records.Store(local.New([]local.Record{{Name: "nas.example", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.77")}}}))
				g.listenerInterfaces.Store(&map[netip.Addr]string{netip.MustParseAddr("127.0.0.1"): "LAN"})
				g.answered = func(_ []byte, clientIP string, _ []byte, transport, listenerIP, listenerInterface string) {
					told <- []string{clientIP, transport, listenerIP, listenerInterface}
					panic("a fault of the row writer")
				}
			}})
			if reply := ask(t, r, newTLSMaterial(t)); !bytes.Contains(reply, []byte{192, 0, 2, 77}) {
				t.Errorf("the client got %x, want the address of the record", reply)
			}
			select {
			case got := <-told:
				if !slices.Equal(got, []string{clientAllowed, want, "127.0.0.1", "LAN"}) || len(told) != 0 {
					t.Errorf("the decider was told %q and %d more, want %s, %s, 127.0.0.1 and LAN once", got, len(told), clientAllowed, want)
				}
			case <-time.After(watchdog):
				t.Error("the decider was not told")
			}
		})
	}
}
