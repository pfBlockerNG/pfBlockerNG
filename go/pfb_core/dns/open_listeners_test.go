package dns

import (
	"maps"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
)

// documentACLs is the acls section of a platform document whose loaded acls hold rest.
func documentACLs(t *testing.T, rest string) platform.ACLs {
	t.Helper()
	d, err := platform.Decode([]byte(`{"version":1,"dns":{"acls":{"state":"loaded",` + rest + `}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return d.DNS.ACLs
}

// Scenario (#6569): given a listener address in openListeners, when a client that no row names asks there, then it is answered, and on
// another address it gets REFUSED; a row wins on every address. On each transport.
func TestAClientThatNoRowNamesIsAnsweredOnAnOpenListenerAlone(t *testing.T) {
	const listener, other = "127.0.0.1", "127.0.0.2"
	m := newTLSMaterial(t)
	for _, tr := range []struct {
		name string
		ask  func(t *testing.T, r *rig, source string, query []byte) []byte
	}{
		{"udp", func(_ *testing.T, r *rig, source string, query []byte) []byte {
			return r.roundTrip(transports[0], source, query)
		}},
		{"tcp", func(_ *testing.T, r *rig, source string, query []byte) []byte {
			return r.roundTrip(transports[1], source, query)
		}},
		{"dot", func(t *testing.T, r *rig, source string, query []byte) []byte {
			c := dialDoT(t, r.serveDoT(m), m, source)
			tcpSend(t, c, query)
			return tcpReply(t, c)
		}},
		{"doh", func(t *testing.T, r *rig, source string, query []byte) []byte {
			c := newDoHClient(t, r.serveDoH(m), m, dohOptions{source: source})
			_, body := c.do(c.post(dohPath, dohMediaType, query))
			return body
		}},
		{"doq", func(t *testing.T, r *rig, source string, query []byte) []byte {
			return dialDoQ(t, r.serveDoQ(m), m, source).query(query)
		}},
	} {
		for _, c := range []struct {
			name, open, client string
			want               dnsmessage.RCode
		}{
			{"no row, open listener", listener, clientAllowed, dnsmessage.RCodeSuccess},
			{"no row, another listener is open", other, clientAllowed, dnsmessage.RCodeRefused},
			{"refuse row, open listener", listener, clientRefused, dnsmessage.RCodeRefused},
		} {
			t.Run(tr.name+"/"+c.name, func(t *testing.T) {
				r := newRig(t, rigConfig{})
				r.autoAnswer(echoAnswer)
				r.g.acl.Set(documentACLs(t, `"rows":[{"netblock":"`+clientRefused+`/32","action":"refuse"}],"openListeners":["`+c.open+`"]`))
				// the test's clients are on loopback, which Unbound's default allows: without it no row names clientAllowed
				rules := *r.g.acl.rules.Load()
				rules.byPrefix = maps.Clone(rules.byPrefix)
				delete(rules.byPrefix, netip.MustParsePrefix("127.0.0.0/8"))
				r.g.acl.rules.Store(&rules)

				reply := parseReply(t, tr.ask(t, r, c.client, buildQuery(t, 0, "name.example.", true)))
				if reply.RCode != c.want {
					t.Errorf("%s asks %s with openListeners [%s]: %v, want %v", c.client, listener, c.open, reply.RCode, c.want)
				}
			})
		}
	}
}

// Scenario (#6569): openListeners by address family, some of them not in their shortest form, and a deny row on an open listener.
func TestAnOpenListenerAllowsWhomNoRowNames(t *testing.T) {
	g := newGateway(&ACL{}, nil, nil, time.Second, t.Logf)
	g.acl.Set(documentACLs(t, `"rows":[{"netblock":"192.0.2.0/24","action":"deny"},{"netblock":"2001:db8:1::/48","action":"allow"}],
		"openListeners":["198.51.100.7","::ffff:198.51.100.9","2001:0DB8:0:0::0001","fe80::1:1"]`))
	query := buildQuery(t, 7, "name.example.", true)
	for _, c := range []struct {
		client, listener string
		want             disposition
	}{
		{"203.0.113.5", "198.51.100.7", toDecider},
		{"203.0.113.5", "::ffff:198.51.100.7", toDecider},
		{"203.0.113.5", "198.51.100.9", toDecider},
		{"203.0.113.5", "198.51.100.8", replyNow},
		{"203.0.113.5", "0.0.0.0", replyNow},
		{"192.0.2.5", "198.51.100.7", hangUp},
		{"2001:db8:2::5", "2001:db8::1", toDecider},
		{"2001:db8:2::5", "2001:db8::2", replyNow},
		{"2001:db8:1::5", "2001:db8::2", toDecider},
		{"fe80::5", "fe80::1:1", toDecider},
		{"fe80::5", "fe80::1:1%em0", toDecider}, // DoH gives the interface too
	} {
		if got, _ := g.screen(netip.MustParseAddr(c.client), netip.MustParseAddr(c.listener), netip.Addr{}, clientUDP, query); got != c.want {
			t.Errorf("%s asks %s: disposition %v, want %v", c.client, c.listener, got, c.want)
		}
	}
}

// Scenario (#6569): a platform may name open listeners and no row at all, as one that has only per-address rules.
func TestOpenListenersNeedNoRows(t *testing.T) {
	acl := &ACL{}
	acl.Set(documentACLs(t, `"openListeners":["198.51.100.7"]`))
	client := netip.MustParseAddr("203.0.113.5")
	for listener, want := range map[string]ACLAction{"198.51.100.7": ACLForward, "198.51.100.8": ACLRefuse} {
		if got := acl.LookupAt(client, netip.MustParseAddr(listener)); got != want {
			t.Errorf("%s asks %s: %v, want %v", client, listener, got, want)
		}
	}
}

// Scenario (#6569): a trace that is not told the listener cannot know whether a client that no row names is allowed. It says so, goes on
// with the other steps, and leaves the answer unknown.
func TestATraceSaysThatAnOpenListenerDecides(t *testing.T) {
	r := newTraceRig(t, nil)
	r.g.SetACL(documentACLs(t, `"rows":[{"netblock":"192.0.2.0/24","action":"allow"},{"netblock":"198.51.100.2/32","action":"refuse"}],
		"openListeners":["203.0.113.1"]`))
	unnamed, block := netip.MustParseAddr("203.0.113.5"), "layers blocked block policy="+clientpolicy.Baseline+" rule=ads.example; cname skipped not_resolved; "
	otherVersion := netip.MustParseAddr("2001:db8:9::5")
	for _, c := range []struct {
		q    TraceQuery
		want string
	}{
		{TraceQuery{Name: "ads.example", Client: unnamed, NoUpstream: true}, "access unknown listener_needed; " + block + "answer unknown unknown because=access"},
		{TraceQuery{Name: "nas.example", Client: unnamed}, "access unknown listener_needed; own_answer pass answered by=local_record; answer unknown unknown because=access"},
		{TraceQuery{Name: "ads.example", Client: unnamed, Listener: netip.MustParseAddr("203.0.113.1"), NoUpstream: true}, block + "answer blocked blocked"},
		{TraceQuery{Name: "ads.example", Client: unnamed, Listener: netip.MustParseAddr("203.0.113.2")}, "access blocked refused; answer blocked refused"},
		{TraceQuery{Name: "ads.example", Client: otherVersion}, "access blocked refused; answer blocked refused"},                                                                         // it can ask no IPv4 address
		{TraceQuery{Name: "ads.example", Client: otherVersion, Transport: "DoH", NoUpstream: true}, "access unknown listener_needed; " + block + "answer unknown unknown because=access"}, // but through a trusted front end
		{TraceQuery{Name: "ads.example", Client: netip.MustParseAddr("198.51.100.2")}, "access blocked refused; answer blocked refused"},
		{TraceQuery{Name: "ads.example", Client: netip.MustParseAddr(tracedOther), NoUpstream: true}, block + "answer blocked blocked"},
	} {
		if got := steps(r.trace(c.q), "allowed", "none", "policies", "not_needed"); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.q, got, c.want)
		}
	}
}
