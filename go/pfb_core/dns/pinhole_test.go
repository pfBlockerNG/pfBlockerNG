package dns

import (
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/pinhole"

	"golang.org/x/net/dns/dnsmessage"
)

var pinholeClock = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// trackedPinholes is what trackPinholes opened, by gateway.
var trackedPinholes sync.Map

type lockedTable struct {
	sync.Mutex
	*pinhole.Table
}

// trackPinholes opens the pinholes in a table of its own, at a clock that stands still, and confirms each at once.
func trackPinholes(g *gateway) {
	table := &lockedTable{Table: pinhole.New()}
	trackedPinholes.Store(g, table)
	g.pinholes = func(client netip.Addr, reply []byte) <-chan struct{} {
		table.Lock()
		defer table.Unlock()
		table.Open(client, reply, pinholeClock)
		return nil
	}
}

// tracked is every pinhole of the gateway as "client>destination lifetime".
func tracked(r *rig) []string {
	tracked, _ := trackedPinholes.Load(r.g)
	table := tracked.(*lockedTable)
	table.Lock()
	defer table.Unlock()
	out := []string{}
	for p := range table.Pinholes() {
		out = append(out, p.Client.String()+">"+p.Destination.String()+" "+p.Expires.Sub(pinholeClock).String())
	}
	slices.Sort(out)
	return out
}

func requireTracked(t *testing.T, r *rig, want ...string) {
	t.Helper()
	if got := tracked(r); !slices.Equal(got, want) {
		t.Fatalf("pinholes: got %q, want %q", got, want)
	}
}

// replyWithAddresses is the reply to query with an A record for each address.
func replyWithAddresses(t *testing.T, query []byte, addrs ...netip.Addr) []byte {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(query); err != nil {
		t.Error(err) // this runs on a serving goroutine
		return nil
	}
	m.Response = true
	for _, a := range addrs {
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: a.As4()},
		})
	}
	wire, err := m.Pack()
	if err != nil {
		t.Error(err)
	}
	return wire
}

var pinholeDestination = netip.MustParseAddr("192.0.2.1")

// A reply opens its addresses to the client that asked, on every transport.
func TestRepliesOpenPinholesOnEveryTransport(t *testing.T) {
	query := func(t *testing.T) []byte { return buildQuery(t, 7, "allowed.example.", true) }
	asks := map[string]func(t *testing.T, r *rig){
		"DoT": func(t *testing.T, r *rig) {
			m := newTLSMaterial(t)
			c := dialDoT(t, r.serveDoT(m), m, clientAllowed)
			tcpSend(t, c, query(t))
			tcpReply(t, c)
		},
		"DoH": func(t *testing.T, r *rig) {
			m := newTLSMaterial(t)
			c := newDoHClient(t, r.serveDoH(m), m, dohOptions{source: clientAllowed})
			if resp, _ := c.do(c.get(dnsParam(query(t)))); resp.StatusCode != http.StatusOK {
				t.Fatalf("DoH status %d", resp.StatusCode)
			}
		},
		"DoQ": func(t *testing.T, r *rig) {
			m := newTLSMaterial(t)
			dialDoQ(t, r.serveDoQ(m), m, clientAllowed).query(doqQuery(t, "allowed.example."))
		},
	}
	for _, tr := range transports {
		asks[tr.name] = func(t *testing.T, r *rig) { r.roundTrip(tr, clientAllowed, query(t)) }
	}
	for name, ask := range asks {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed, beforeServe: trackPinholes})
			r.autoAnswer(func(q decidedQuery) []byte { return replyWithAddresses(t, q.wire, pinholeDestination) })
			ask(t, r)
			requireTracked(t, r, clientAllowed+">192.0.2.1 11m0s")
		})
	}
}

// What pfB-DNS answers without the decider opens pinholes too: a local record's address is as good as any.
func TestALocalRecordOpensAPinhole(t *testing.T) {
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed, beforeServe: func(g *gateway) {
				trackPinholes(g)
				g.records.Store(local.New([]local.Record{{Name: "nas.example", Addrs: []netip.Addr{pinholeDestination}}}))
			}})
			r.roundTrip(tr, clientAllowed, buildQuery(t, 7, "nas.example.", true))
			requireTracked(t, r, clientAllowed+">192.0.2.1 11m0s")
		})
	}
}

// Nothing opens for a blocked name, or for a reply that came too late and went out as SERVFAIL.
func TestRepliesWithoutAnAllowedAddressOpenNothing(t *testing.T) {
	t.Run("blocked", func(t *testing.T) {
		r := newRig(t, rigConfig{acl: aclMixed, beforeServe: trackPinholes})
		r.autoAnswer(func(q decidedQuery) []byte { return replyWithAddresses(t, q.wire, netip.IPv4Unspecified()) })
		r.roundTrip(transports[0], clientAllowed, buildQuery(t, 7, "blocked.example.", true))
		requireTracked(t, r)
	})
	t.Run("late", func(t *testing.T) {
		// The grace makes the limit of the query zero: every answer comes too late.
		r := newRig(t, rigConfig{acl: aclMixed, timeout: time.Hour, grace: -2 * time.Hour, beforeServe: trackPinholes})
		r.autoAnswer(func(q decidedQuery) []byte { return replyWithAddresses(t, q.wire, pinholeDestination) })
		servfailFor(t, r.roundTrip(transports[0], clientAllowed, buildQuery(t, 7, "allowed.example.", true)))
		requireTracked(t, r)
	})
}

// A UDP client whose reply does not fit gets no address, so it has none open until it asks again over TCP.
func TestATruncatedReplyOpensNothing(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, beforeServe: trackPinholes})
	var many []netip.Addr
	for i := range 40 { // over the 512 bytes of a client without EDNS
		many = append(many, netip.AddrFrom4([4]byte{198, 18, 0, byte(i + 1)}))
	}
	r.autoAnswer(func(q decidedQuery) []byte { return replyWithAddresses(t, q.wire, many...) })
	query := buildQuery(t, 7, "allowed.example.", true)
	if reply := r.roundTrip(transports[0], clientAllowed, query); reply[2]&0x02 == 0 {
		t.Fatalf("the UDP reply is not truncated: %x", reply)
	}
	requireTracked(t, r)
	r.roundTrip(transports[1], clientAllowed, query)
	if got := tracked(r); len(got) != len(many) {
		t.Fatalf("over TCP: %d pinholes, want %d", len(got), len(many))
	}
}

// A reply is sent once its pinholes are open, on every transport, and one that waits holds no other client back: neither an answer of the
// decider nor one that pfB-DNS has itself.
func TestAReplyIsSentOnceItsPinholesAreOpen(t *testing.T) {
	for _, tr := range transports {
		for _, name := range []string{"allowed.example.", "nas.example."} {
			t.Run(tr.name+" "+name, func(t *testing.T) {
				opened, asked := make(chan struct{}), make(chan struct{}, 1)
				r := newRig(t, rigConfig{acl: aclMixed, beforeServe: func(g *gateway) {
					g.records.Store(local.New([]local.Record{{Name: "nas.example", Addrs: []netip.Addr{pinholeDestination}}}))
					g.pinholes = func(client netip.Addr, _ []byte) <-chan struct{} {
						if client != netip.MustParseAddr(clientAllowed) {
							return nil
						}
						asked <- struct{}{}
						return opened
					}
				}})
				r.autoAnswer(func(q decidedQuery) []byte { return replyWithAddresses(t, q.wire, pinholeDestination) })
				replied := make(chan struct{})
				go func() {
					defer close(replied)
					r.roundTrip(tr, clientAllowed, buildQuery(t, 7, name, true))
				}()
				<-asked
				r.roundTrip(tr, otherClient, buildQuery(t, 8, name, true)) // answered while the first one waits
				select {
				case <-replied:
					t.Error("the reply was sent before its pinhole was open")
				default:
				}
				close(opened)
				<-replied
			})
		}
	}
}

// Scenario (#5744): what SetPinholes set opens the pinholes of every server the gateway starts after it.
func TestAServerOpensThePinholesTheGatewayWasGiven(t *testing.T) {
	g := &Gateway{}
	opened := make(chan struct{})
	g.SetPinholes(func(netip.Addr, []byte) <-chan struct{} { return opened })
	p := g.config(&Config{}, decider.Options{}, nil).pinholes
	if p == nil || p(netip.MustParseAddr(clientAllowed), nil) != opened {
		t.Error("a server that starts does not open the pinholes with what the gateway was given")
	}
}

// With as many UDP queries in flight as the settings allow, a reply that pfB-DNS has itself is sent at once: no more of them pile up.
func TestAUDPReplyWaitsForNoPinholeAtTheLimit(t *testing.T) {
	const limit = 16
	opened := make(chan struct{})
	r := newRig(t, rigConfig{acl: aclMixed, beforeServe: func(g *gateway) {
		g.setLimits(Limits{UDPQueries: limit})
		g.records.Store(local.New([]local.Record{{Name: "nas.example", Addrs: []netip.Addr{pinholeDestination}}}))
		g.pinholes = func(netip.Addr, []byte) <-chan struct{} { return opened }
	}})
	r.g.udpInflight.Store(limit)
	defer func() { close(opened); r.g.udpInflight.Add(-limit) }()
	r.roundTrip(transports[0], clientAllowed, buildQuery(t, 7, "nas.example.", true))
	if n := r.g.udpInflight.Load(); n != limit {
		t.Errorf("%d UDP queries are in flight, want %d", n, limit)
	}
}
