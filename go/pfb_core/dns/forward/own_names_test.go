package forward

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ownCase is one question and what pfB-DNS says to it when it forwards itself. asked: the server is sent it, and answers.
type ownCase struct {
	name  string
	qtype dnsmessage.Type
	rcode dnsmessage.RCode
	data  string // the answer's address or PTR target; "": none
	asked bool
}

const (
	noName = dnsmessage.RCodeNameError
	noErr  = dnsmessage.RCodeSuccess
	loop6  = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."
)

// checkOwnNames asks r each case and compares the reply, and how often server was asked.
func checkOwnNames(t *testing.T, r *Router, server *plainServer, cases []ownCase) {
	t.Helper()
	none := func(context.Context, []byte) []byte { return nil }
	for _, c := range cases {
		before := server.asked.Load()
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		out := r.Exchange(ctx, query(t, c.name, c.qtype, false, false), none)
		cancel()
		if asked := server.asked.Load() != before; asked != c.asked {
			t.Errorf("%s %v: sent to the server %t, want %t", c.name, c.qtype, asked, c.asked)
		}
		var m dnsmessage.Message
		if err := m.Unpack(out); err != nil {
			t.Errorf("%s %v: no reply: %v", c.name, c.qtype, err)
			continue
		}
		if c.asked {
			continue
		}
		data, owner := "", c.name
		if len(m.Answers) > 0 {
			switch b := m.Answers[0].Body.(type) {
			case *dnsmessage.AResource:
				data = "127.0.0.1"
				if b.A != [4]byte{127, 0, 0, 1} {
					data = "another A"
				}
			case *dnsmessage.AAAAResource:
				data = "::1"
				if b.AAAA != [16]byte{15: 1} {
					data = "another AAAA"
				}
			case *dnsmessage.PTRResource:
				data = b.PTR.String()
			}
		}
		for _, a := range m.Answers {
			if owner = a.Header.Name.String(); a.Header.TTL > 60 {
				t.Errorf("%s %v: TTL %d, want a minute at most", c.name, c.qtype, a.Header.TTL)
			}
		}
		if owner != c.name || !m.Response || m.ID != 0x4298 || m.RCode != c.rcode || data != c.data {
			t.Errorf("%s %v: %v %q, want %v %q", owner, c.qtype, m.RCode, data, c.rcode, c.data)
		}
		if c.data == "" && (len(m.Authorities) != 1 || !strings.HasSuffix(strings.ToLower("."+c.name), "."+strings.ToLower(strings.TrimPrefix(m.Authorities[0].Header.Name.String(), "."))) || m.Authorities[0].Header.Type != dnsmessage.TypeSOA || m.Authorities[0].Header.TTL > 60) {
			t.Errorf("%s %v: authority %v, want one SOA of a zone that holds the name, which lets the client keep the answer for a minute at most", c.name, c.qtype, m.Authorities)
		}
	}
}

// Scenario (#4357): in Standalone mode a name that means nothing outside the network is answered by pfB-DNS as Unbound does it, and no
// server sees it; its neighbours that are public names are forwarded.
func TestNamesThatMeanNothingOutsideAreNotForwarded(t *testing.T) {
	server := newPlainServer(t, aRecord("192.0.2.10", 60))
	r := NewWith(Config{Servers: []Server{{Transport: UDP, Addr: server.addr}}, Timeout: 2 * time.Second}, nil, nil, t.Logf, Seams{Clock: newClock()})
	t.Cleanup(r.Close)
	a, aaaa, ptr, mx, soa := dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypePTR, dnsmessage.TypeMX, dnsmessage.TypeSOA
	const ds = dnsmessage.Type(43)
	checkOwnNames(t, r, server, []ownCase{
		{"localhost.", a, noErr, "127.0.0.1", false},
		{"LocalHost.", aaaa, noErr, "::1", false},
		{"app.localhost.", a, noErr, "127.0.0.1", false},
		{"localhost.", mx, noErr, "", false},
		{"1.0.0.127.in-addr.arpa.", ptr, noErr, "localhost.", false},
		{loop6, ptr, noErr, "localhost.", false},
		{"0.0.127.in-addr.arpa.", ptr, noErr, "", false}, // above localhost's
		{"2.0.0.127.in-addr.arpa.", ptr, noName, "", false},
		{"x.invalid.", a, noName, "", false},
		{"expyuzz4wqqyqhjn.Onion.", a, noName, "", false},
		{"x.test.", a, noName, "", false},
		{"nas.home.arpa.", a, noName, "", false},
		{"home.arpa.", soa, noErr, "", false},
		{"_dns.resolver.arpa.", dnsmessage.Type(64), noName, "", false},
		{"5.1.168.192.in-addr.arpa.", ptr, noName, "", false},
		{"5.0.0.10.in-addr.arpa.", ptr, noName, "", false},
		{"5.0.16.172.in-addr.arpa.", ptr, noName, "", false},
		{"5.0.31.172.in-addr.arpa.", ptr, noName, "", false},
		{"5.0.64.100.in-addr.arpa.", ptr, noName, "", false},
		{"5.0.127.100.in-addr.arpa.", ptr, noName, "", false},
		{"5.0.254.169.in-addr.arpa.", ptr, noName, "", false},
		{"1.0.0.0.d.f.ip6.arpa.", ptr, noName, "", false},
		{"1.0.0.0.0.8.e.f.ip6.arpa.", ptr, noName, "", false},
		{"x.service.arpa.", a, noName, "", false},
		{"5.0.0.0.in-addr.arpa.", ptr, noName, "", false},
		{"5.2.0.192.in-addr.arpa.", ptr, noName, "", false},
		{"5.100.51.198.in-addr.arpa.", ptr, noName, "", false},
		{"5.113.0.203.in-addr.arpa.", ptr, noName, "", false},
		{"255.255.255.255.in-addr.arpa.", ptr, noErr, "", false},
		{strings.Repeat("0.", 32) + "ip6.arpa.", ptr, noErr, "", false},
		{"1.0.0.0.0.9.e.f.ip6.arpa.", ptr, noName, "", false},
		{"1.0.0.0.0.a.e.f.ip6.arpa.", ptr, noName, "", false},
		{"1.0.0.0.0.b.e.f.ip6.arpa.", ptr, noName, "", false},
		{"1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", ptr, noName, "", false},
		// no address, but not "no such name", which would deny every name below it too (RFC 8020 2): "com." is such a name
		{"printer.", a, noErr, "", false},
		{"printer.", aaaa, noErr, "", false},

		// whether a zone is signed is for its parent to say (RFC 8375 4): a client that checks signatures trusts no answer below it otherwise
		{"home.arpa.", ds, noErr, "", true},
		{"168.192.in-addr.arpa.", ds, noErr, "", true},
		{"localhost.", ds, noErr, "", true},
		{"nas.home.arpa.", ds, noName, "", false},
		{".", a, noErr, "", true},
		{"example.com.", a, noErr, "", true},
		{"notlocalhost.example.", a, noErr, "", true},
		{"invalid.example.", a, noErr, "", true},
		{"arpa.", soa, noErr, "", true},
		{"com.", dnsmessage.TypeNS, noErr, "", true},
		{"5.0.15.172.in-addr.arpa.", ptr, noErr, "", true},
		{"5.0.32.172.in-addr.arpa.", ptr, noErr, "", true},
		{"5.0.63.100.in-addr.arpa.", ptr, noErr, "", true},
		{"5.0.128.100.in-addr.arpa.", ptr, noErr, "", true},
		{"9.9.9.9.in-addr.arpa.", ptr, noErr, "", true},
		{"1.0.0.0.c.e.f.ip6.arpa.", ptr, noErr, "", true},
	})
}

// Scenario (#4357): the names of the system's domain are forwarded like any other unless the platform says that the domain is the
// network's own: then a name nobody has is no name, while the domain itself is there.
func TestTheSystemsDomainIsForwardedUnlessItIsTheNetworksOwn(t *testing.T) {
	a := dnsmessage.TypeA
	for domain, cases := range map[string][]ownCase{
		"": {{"nobody.corp.example.", a, noErr, "", true}, {"corp.example.", a, noErr, "", true}},
		"corp.example": {{"nobody.Corp.Example.", a, noName, "", false}, {"corp.example.", a, noErr, "", false}, {"corp.example.", dnsmessage.Type(43), noErr, "", true},
			{"nobody.example.", a, noErr, "", true}, {"notcorp.example.", a, noErr, "", true}},
		// the zone above this one is pfB-DNS's to answer too, so its DS record is not asked for; the domain is there all the same
		"lan.home.arpa": {{"lan.home.arpa.", dnsmessage.Type(43), noErr, "", false}, {"home.arpa.", dnsmessage.Type(43), noErr, "", true},
			{"nas.lan.home.arpa.", a, noName, "", false}, {"lan.home.arpa.", a, noErr, "", false}},
		"lan.localhost": {{"lan.localhost.", dnsmessage.Type(43), noErr, "", false}},
	} {
		server := newPlainServer(t, aRecord("192.0.2.10", 60))
		r := NewWith(Config{Servers: []Server{{Transport: UDP, Addr: server.addr}}, LocalDomain: domain, Timeout: 2 * time.Second}, nil, nil, t.Logf,
			Seams{Clock: newClock()})
		checkOwnNames(t, r, server, cases)
		r.Close()
	}
}

// Scenario (#4357): a domain override goes before pfB-DNS's own answer, so an override for a private reverse zone, a special name or the
// system's domain still reaches its server.
func TestADomainOverrideGoesBeforePfbDNSsOwnAnswer(t *testing.T) {
	inside, public := newPlainServer(t, aRecord("192.0.2.20", 60)), newPlainServer(t, aRecord("192.0.2.10", 60))
	to := func(s *plainServer) []Server { return []Server{{Transport: UDP, Addr: s.addr}} }
	r := NewWith(Config{Servers: to(public), LocalDomain: "corp.example", Timeout: 2 * time.Second, Domains: []DomainRoute{
		{Domain: "1.168.192.in-addr.arpa", Servers: to(inside)}, {Domain: "lab.test", Servers: to(inside)}, {Domain: "corp.example", Servers: to(inside)}}},
		nil, nil, t.Logf, Seams{Clock: newClock()})
	t.Cleanup(r.Close)
	checkOwnNames(t, r, inside, []ownCase{
		{"5.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, noErr, "", true},
		{"5.2.168.192.in-addr.arpa.", dnsmessage.TypePTR, noName, "", false},
		{"a.lab.test.", dnsmessage.TypeA, noErr, "", true},
		{"a.corp.example.", dnsmessage.TypeA, noErr, "", true},
	})
	if n := public.asked.Load(); n != 0 {
		t.Errorf("the public server was asked %d times, want never", n)
	}
}

// Scenario (#4357): a name without records that has a local record or a domain override below it exists (RFC 8020 3.1): "no such name"
// would let a cache between the client and pfB-DNS deny the names below it.
func TestANameAboveAConfiguredOneExists(t *testing.T) {
	server := newPlainServer(t, aRecord("192.0.2.10", 60))
	to := []Server{{Transport: UDP, Addr: server.addr}}
	r := NewWith(Config{Servers: to, Timeout: 2 * time.Second, Domains: []DomainRoute{{Domain: "lab.attic.home.arpa", Servers: to}},
		Has: func(name string) bool { return name == "floor.home.arpa" }}, nil, nil, t.Logf, Seams{Clock: newClock()})
	t.Cleanup(r.Close)
	checkOwnNames(t, r, server, []ownCase{
		{"Floor.home.arpa.", dnsmessage.TypeA, noErr, "", false},
		{"attic.home.arpa.", dnsmessage.TypeA, noErr, "", false},
		{"tic.home.arpa.", dnsmessage.TypeA, noName, "", false},
		{"cellar.home.arpa.", dnsmessage.TypeA, noName, "", false},
	})
}

// Scenario (#4357): a name of the system's domain is not forwarded even when no reply to it can be made; no reply is a SERVFAIL.
func TestAnOwnNameWithoutAReplyIsNotForwarded(t *testing.T) {
	server := newPlainServer(t, aRecord("192.0.2.10", 60))
	r := NewWith(Config{Servers: []Server{{Transport: UDP, Addr: server.addr}}, LocalDomain: "my lan", Timeout: 2 * time.Second}, nil, nil, t.Logf,
		Seams{Clock: newClock()})
	t.Cleanup(r.Close)
	out := r.Exchange(t.Context(), query(t, "nas.my lan.", dnsmessage.TypeA, false, false), nil)
	if out != nil || server.asked.Load() != 0 {
		t.Errorf("reply %x, the server asked %d times; want no reply and no question", out, server.asked.Load())
	}
}

// Scenario (#4357): Unbound mode leaves these names to Unbound, which has its own settings for them; its fallback servers, which are
// public, are not sent them while Unbound counts as down (#6532). A trace says that pfB-DNS answered.
func TestTheFallbackServersDoNotGetTheseNamesEither(t *testing.T) {
	server := newPlainServer(t, aRecord("192.0.2.10", 60))
	r := NewWith(Config{Unbound: true, Fallback: []Server{{Transport: UDP, Addr: server.addr}}, Timeout: 2 * time.Second}, nil, nil, t.Logf,
		Seams{Clock: newClock(), ProbeEvery: time.Hour})
	t.Cleanup(r.Close)
	r.down.Store(true)
	checkOwnNames(t, r, server, []ownCase{{"5.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, noName, "", false}})

	wire := query(t, "nas.home.arpa.", dnsmessage.TypeA, false, false)
	unbound := func(_ context.Context, w []byte) []byte { return reply(aRecord("192.0.2.53", 60), w) }
	var m dnsmessage.Message
	r.down.Store(false)
	if err := m.Unpack(r.Exchange(t.Context(), wire, unbound)); err != nil || len(m.Answers) != 1 {
		t.Errorf("Unbound answers: %v %+v, want Unbound's reply", err, m)
	}
	r.down.Store(true)
	tr := r.Tracer()
	defer tr.Close()
	if _, hop := tr.Exchange(t.Context(), wire, func(context.Context, []byte) []byte { return nil }); hop.Route != "local" {
		t.Errorf("the trace's route is %q, want local", hop.Route)
	}
}
