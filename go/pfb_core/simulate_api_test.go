package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// simulatorRig is SimulateTraffic over a serving pfB-DNS, whose Unbound answers from hosts, and over the IP sets of listedRig.
type simulatorRig struct {
	*clientsRig
	lists *listedRig
	set   dnsbl.Set   // Baseline's
	asked chan string // the names Unbound was asked
}

// simulatedHosts is what Unbound has: addresses, or a CNAME target. A name that is not here does not exist.
var simulatedHosts = map[string]string{
	"free.example": "203.0.113.200", "blocked.example": "203.0.113.200", "both.example": "192.0.2.9", "listed.example": "192.0.2.9",
	"partly.example": "192.0.2.9 203.0.113.200", "alias.example": "tracker.example", "tracker.example": "192.0.2.9", "kids.example": "203.0.113.200",
	"typed.example": "203.0.113.200", "land.example": "198.51.100.77", "bing.example": "203.0.113.200 3fff::1", "dual.example": "203.0.113.200 3fff::1", "a.dual6.example": "203.0.113.200 3fff::1", "doh.example": "203.0.113.200", "www.typed.example": "203.0.113.200", "sub.blocked.example": "203.0.113.200", "v4.example": "203.0.113.200", "two.example": "192.0.2.9 192.0.2.5",
	"dup.example": "free.example", "pair.example": "192.0.2.9 192.0.2.10",
	"mapped.example": "::ffff:192.0.2.9", "duck.example": "203.0.113.200 3fff::1", "safe.duck.example": "203.0.113.200", "wpad": "203.0.113.200", "far.example": "near.example", "near.example": "tracker.example", "zip": "203.0.113.200",
}

func newSimulatorRig(t *testing.T) *simulatorRig {
	t.Helper()
	fallback := publicFallback
	publicFallback = nil // no test asks a server on the internet
	t.Cleanup(func() { publicFallback = fallback })
	r := &simulatorRig{clientsRig: newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges)), lists: newListedRig(t), asked: make(chan string, 64)}
	unbound, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unbound.Close() })
	go r.unbound(unbound)
	storeOwnPlatform(t, r.state, r.port, unbound.LocalAddr().String())
	r.document(loadedAliases(consoles), loadedSchedules(workRanges))
	r.changed()
	r.lists.dns = r.h
	r.build(nil, nil, "typed.example")
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.publish()
	r.becomes(otherAddr, working, "p.kids")
	return r
}

// ownRules is a Custom Source of the user's own domains, in the mode given.
func ownRules(mode string, domains ...string) dnsbl.Feed {
	return dnsbl.Feed{Name: "Own_" + mode, Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Mode: mode, Rows: domains}
}

// build has Baseline and the policy p.kids block, less the domains each allows; publish puts it in force.
func (r *simulatorRig) build(base, kids []string, deny ...string) {
	dnsValues, policy := r.h.dnsSettings()
	dnsValues["cnameValidation"] = true
	set := blockingSet("kids.example")
	set.PSL = []byte("// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n")
	set.Feeds = append(set.Feeds, ownRules("permit", kids...), ownRules("", deny...))
	r.layers = []decider.Layer{{ID: "p.kids", DNS: dnsValues, Policy: policy, Set: set}}
	r.set = blockingSet("blocked.example", "both.example", "tracker.example", "kids.example", "vanished.example")
	r.set.Feeds = append(r.set.Feeds, ownRules("permit", base...), ownRules(dnsbl.NoAAAA, "v4.example", "dual.example", ".dual6.example"))
	r.set.SafeSearch = []dnsbl.SafeSearch{{Host: "doh.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"}, {Host: "bing.example", A: "203.0.113.210", List: "safesearch"}, {Host: "duck.example", A: "cname", AAAA: "safe.duck.example", List: "safesearch"}}
}

// publish is clientsRig's update with Baseline's set and CNAME Validation on.
func (r *simulatorRig) publish() {
	r.t.Helper()
	config := settings.ClientPolicies(r.h.projection("policy/clients"))
	clients, err := json.Marshal(config)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := decider.WriteSnapshot(filepath.Join(r.state, snapshotFile), r.set, r.layers[0].DNS, r.layers[0].Policy, decider.Policies{Clients: clients, Layers: r.layers}); err != nil {
		r.t.Fatal(err)
	}
	r.h.reload()
	r.settled()
}

func (r *simulatorRig) unbound(c net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		wire := buf[:n]
		if n > 16 && wire[0] == '\r' { // the PROXY header with the client's address
			wire = wire[min(n, 16+int(binary.BigEndian.Uint16(wire[14:]))):]
		}
		var m dnsmessage.Message
		if m.Unpack(wire) != nil || len(m.Questions) != 1 {
			continue
		}
		q := m.Questions[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
		select {
		case r.asked <- name:
		default:
		}
		m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
		if name == "broken.example" {
			m.RCode = dnsmessage.RCodeServerFailure
		} else if simulatedHosts[name] == "" {
			m.RCode = dnsmessage.RCodeNameError
		}
		for name := name; simulatedHosts[name] != ""; {
			head := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 60}
			next := ""
			for host := range strings.FieldsSeq(simulatedHosts[name]) {
				if a, err := netip.ParseAddr(host); err != nil {
					head.Type, next = dnsmessage.TypeCNAME, host
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(host + ".")}})
				} else if q.Type == dnsmessage.TypeAAAA && a.Is6() {
					head.Type = dnsmessage.TypeAAAA
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
				} else if q.Type == dnsmessage.TypeA && a.Is4() {
					head.Type = dnsmessage.TypeA
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.AResource{A: a.As4()}})
				}
			}
			name = next
		}
		if out, err := m.Pack(); err == nil {
			_, _ = c.WriteTo(out, from)
		}
	}
}

type simulatedFinding struct {
	Layer, Code string
	Params      map[string]string
}

type simulatedReply struct {
	Input struct {
		Kind, Target, Client, Direction, Qtype, Transport, Listener string
		Time                                                        int64
		ResolveUpstream                                             bool
	}
	Segments  []dns.Segment
	Diagnosis []simulatedFinding
	Changes   []change
}

func simulate(l *lister, t *testing.T, params string) (reply simulatedReply) {
	t.Helper()
	methods := map[string]method{}
	l.wrap(methods)
	got, err := methods["SimulateTraffic"].call(t.Context(), []byte(params))
	if err != nil {
		t.Fatalf("SimulateTraffic %s: %v", params, err)
	}
	asJSON(t, got, &reply)
	return reply
}

func (r *simulatorRig) simulate(params string) simulatedReply {
	r.t.Helper()
	return simulate(r.lists.lister, r.t, params)
}

// kidAsks is the traffic of a client that p.kids applies to.
func kidAsks(target string) string {
	return fmt.Sprintf(`{"target": %q, "client": %q, "time": %d}`, target, otherAddr, working.Unix())
}

// short is the diagnosis.
func (s simulatedReply) short() string {
	args := func(m map[string]string) (out string) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			out += " " + k + "=" + m[k]
		}
		return out
	}
	var found []string
	for _, d := range s.Diagnosis {
		found = append(found, strings.TrimSpace(d.Layer+" "+d.Code)+args(d.Params))
	}
	return strings.Join(found, "; ")
}

func (s simulatedReply) segment(id string) (found dns.Segment) {
	for _, seg := range s.Segments {
		if seg.ID == id {
			return seg
		}
	}
	return found
}

// Scenario (#4300): the diagnosis names each layer that blocks (DNS, a CNAME target, IP, or both), a failed resolution, or nothing that Core
// knows of.
func TestSimulateTrafficNamesTheLayersThatBlock(t *testing.T) {
	r := newSimulatorRig(t)
	const base = clientpolicy.Baseline
	plain := func(target string) string { return fmt.Sprintf(`{"target": %q}`, target) }
	for _, c := range []struct{ params, want string }{
		{plain("free.example"), "none"},
		{plain("203.0.113.200"), "none"},
		{plain("blocked.example"), "dns blocked policy=" + base + " rule=blocked.example"},
		{plain("listed.example"), "ip blocked"},
		{plain("192.0.2.9"), "ip blocked"},
		{plain("partly.example"), "ip some_blocked"},
		{plain("both.example"), "dns blocked policy=" + base + " rule=both.example; ip blocked"},
		{plain("alias.example"), "dns cname_blocked name=tracker.example policy=" + base + " rule=tracker.example; ip blocked"},
		{plain("two.example"), "ip some_blocked; ip firewall_decides"},
		{plain("land.example"), "ip blocked"},
		{plain("gone.example"), "dns no_record rcode=NXDOMAIN"},
		{`{"target": "free.example", "qtype": "AAAA"}`, "dns no_record rcode=NOERROR"},
		{plain("broken.example"), "dns resolution_failed rcode=SERVFAIL; ip not_resolved"},
		{plain("doh.example"), "dns safesearch policy=" + base + " rule=doh.example"},
		{`{"target": "dual.example", "qtype": "AAAA"}`, "dns no_aaaa policy=" + base + " rule=dual.example"},
		{`{"target": "a.dual6.example", "qtype": "AAAA"}`, "dns no_aaaa policy=" + base + " rule=.dual6.example"},
		{`{"target": "v4.example", "qtype": "AAAA"}`, "dns no_aaaa policy=" + base + " rule=v4.example; dns no_record"}, // it has no IPv6
		{plain("vanished.example"), "dns blocked policy=" + base + " rule=vanished.example; dns no_record"},
		{`{"target": "blocked.example", "qtype": "TXT"}`, "dns blocked policy=" + base + " rule=blocked.example"},
		{plain("bing.example"), "none"}, // redirected, and reached
		{`{"target": "bing.example", "qtype": "AAAA"}`, "dns safesearch policy=" + base + " rule=bing.example"},
		{plain("kids.example"), "dns blocked policy=" + base + " rule=kids.example"},
		{kidAsks("kids.example"), "dns blocked policy=p.kids rule=kids.example"},
		{kidAsks("typed.example"), "dns blocked policy=p.kids rule=typed.example"},
		{fmt.Sprintf(`{"target": "kids.example", "client": %q, "time": %d}`, otherAddr, evening.Unix()), "dns blocked policy=" + base + " rule=kids.example"}, // the Schedule of p.kids is over
		{plain("typed.example"), "none"},
		{`{"target": "mapped.example", "qtype": "AAAA"}`, "ip blocked"}, // reached over IPv4
		{`{"target": "duck.example", "qtype": "AAAA"}`, "dns safesearch policy=" + base + " rule=duck.example"},
	} {
		if got := r.simulate(c.params).short(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.params, got, c.want)
		}
	}
}

// Scenario (#4300): a client that may be a User known by its MAC address is not told that nothing blocks.
func TestSimulateTrafficOfAClientThatIsNotKnown(t *testing.T) {
	r := newSimulatorRig(t)
	waitFor(t, func() bool { return r.h.clients.Load().policies.NeedsMAC() })
	for _, name := range []string{"free.example", "blocked.example"} {
		if got := r.simulate(fmt.Sprintf(`{"target": %q, "client": "198.51.100.5"}`, name)).short(); got != "dns unknown because=clients" {
			t.Errorf("%s: %s, want dns unknown because=clients", name, got)
		}
	}
}

// Scenario (#4300): the steps are the DNS trace's, then the IP lists' for each address, then the firewall's, which is the platform's to fill.
func TestSimulateTrafficsSegments(t *testing.T) {
	r := newSimulatorRig(t)
	ids := func(s simulatedReply) string {
		var out []string
		for _, seg := range s.Segments {
			out = append(out, seg.ID)
		}
		return strings.Join(out, " ")
	}
	type address struct {
		Address, Status, Code string
		Sets                  []struct{ Table string }
	}
	details := func(s simulatedReply) (out []address) {
		asJSON(t, s.segment("ip_lists").Details, &out)
		return out
	}
	got := r.simulate(`{"target": "HTTPS://user:secret@Partly.Example.:8443/a?b=c", "transport": "TCP", "listener": "192.0.2.1", "time": 5}`)
	if ids(got) != "access own_answer clients layers resolution cname answer ip_lists firewall" {
		t.Errorf("the steps are %s, want the DNS trace's, ip_lists and firewall", ids(got))
	}
	if in := got.Input; in.Kind != "domain" || in.Target != "partly.example" || in.Qtype != "A" || in.Transport != "TCP" || in.Listener != "192.0.2.1" || in.Time != 5 || !in.ResolveUpstream {
		t.Errorf("the input is %+v, want partly.example, A, TCP, 192.0.2.1 and time 5", in)
	}
	if s := got.segment("ip_lists"); s.Status != dns.Alert || s.Code != "some_blocked" {
		t.Errorf("the IP lists: %+v, want some_blocked", s)
	}
	if d := details(got); len(d) != 2 || d[0].Address != "192.0.2.9" || d[0].Status != "blocked" || d[0].Sets[0].Table != "pfB_Abuse_v4" || d[1].Status != "pass" || d[1].Code != "no_match" {
		t.Errorf("the addresses: %+v, want 192.0.2.9 blocked and the other no_match", d)
	}
	if f := got.Segments[len(got.Segments)-1]; f.Status != dns.Unknown || f.Code != "platform" {
		t.Errorf("the firewall's step: %+v, want unknown platform", f)
	}
	for target, want := range map[string]string{"192.0.2.9": "192.0.2.9", "https://192.0.2.9/x": "192.0.2.9", "::ffff:192.0.2.9": "192.0.2.9", "http://[2001:db8::1]:80/": "2001:db8::1", "2001:DB8::1": "2001:db8::1",
		"192.0.2.9.": "192.0.2.9", "http://192.0.2.9./x": "192.0.2.9", "192.0.2.9/admin": "192.0.2.9", "192.0.2.9/2024": "192.0.2.9", "192.0.2.9?80": "192.0.2.9", "http://192.0.2.9/24": "192.0.2.9", "192.0.2.9:443/": "192.0.2.9", "2001:db8::1/path": "2001:db8::1", "[2001:db8::1]:443": "2001:db8::1"} {
		got := r.simulate(fmt.Sprintf(`{"target": %q}`, target))
		if ids(got) != "ip_lists firewall" || got.Input.Kind != "address" || got.Input.Target != want || details(got)[0].Address != want || got.segment("ip_lists").Code != "blocked" {
			t.Errorf("%s: %+v", target, got)
		}
	}
	for target, want := range map[string]string{"bücher.example/path": "xn--bcher-kva.example", "free.example:443/": "free.example", "free.example/login?next=https://other.example/": "free.example",
		"https://free.example/sale-50%-off": "free.example", "https://user:p@ss@free.example?x=/@y": "free.example", "free.example#a@b": "free.example", "http://free.example:/": "free.example",
		`http://free.example\\@other.example/`: "free.example", `free.example\\https://other.example/`: "free.example"} {
		if got := r.simulate(fmt.Sprintf(`{"target": %q}`, target)).Input; got.Target != want || got.Kind != "domain" {
			t.Errorf("%s: %+v, want %s", target, got, want)
		}
	}

	// Of two addresses one is blocked and one is not known: both are said.
	r.lists.crowdSec.flushed = false
	if got := r.simulate(`{"target": "partly.example"}`).short(); got != "ip some_blocked; ip unknown" {
		t.Errorf("one blocked, one not known: %s", got)
	}
	r.lists.crowdSec.flushed = true

	if got := r.simulate(kidAsks("gone.example")); got.Input.Client != otherAddr.String() || got.segment("ip_lists").Status != dns.Skipped || got.segment("ip_lists").Code != "no_address" {
		t.Errorf("a name that does not exist: %+v, want no_address for the client %s", got, otherAddr)
	}

	// What a blocked name has is asked for the IP step alone: the client is given the block.
	got = r.simulate(`{"target": "both.example"}`)
	if s := got.segment("resolution"); s.Code != "not_needed" || details(got)[0].Address != "192.0.2.9" {
		t.Errorf("a blocked name: %+v, %+v", s, details(got))
	}
	for len(r.asked) > 0 {
		<-r.asked
	}
	got = r.simulate(`{"target": "both.example", "resolveUpstream": false}`)
	if s := got.segment("ip_lists"); s.Status != dns.Unknown || s.Code != "not_resolved" || len(r.asked) != 0 || got.short() !=
		"dns blocked policy="+clientpolicy.Baseline+" rule=both.example; ip not_resolved" {
		t.Errorf("a blocked name, nothing resolved: %+v, %s, %d queries", s, got.short(), len(r.asked))
	}
	if got := r.simulate(`{"target": "free.example", "resolveUpstream": false}`).short(); got != "dns unknown because=resolution; ip not_resolved" {
		t.Errorf("nothing resolved: %s", got)
	}
}

// Scenario (#4300): a set blocks an address for a connection that goes out only where a rule of pfBlockerNG's uses it so. A Permit beside it, or a
// set for the administrator's own rules, leaves it to the firewall, and what cannot be told is never a pass.
func TestSimulateTrafficJudgesTheSetsOfAnAddress(t *testing.T) {
	r := newListedRig(t)
	at := func(addr string) string {
		s := simulate(r.lister, t, fmt.Sprintf(`{"target": %q}`, addr))
		seg := s.segment("ip_lists")
		return string(seg.Status) + " " + seg.Code + ": " + s.short()
	}
	r.set("ip-set/In/ipv4", map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"ingress"}}, "203.0.113.50")
	r.set("ip-set/Typed/ipv4", map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"egress"}}, "203.0.113.60")
	r.lists(map[string]string{"deny/Abuse.A1_v4": "192.0.2.0/25 198.51.100.7", "deny/Abuse.Land_v4": "198.51.100.0/24",
		"deny/Abuse.Abuse_custom_v4": "203.0.113.60 192.0.2.5", "deny/Spam.S1_v4": "192.0.2.5"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Land_v4"],"pfB_Typed_v4":["deny/Abuse.Abuse_custom_v4 typed"],"pfB_Spam_v4":["deny/Spam.S1_v4"]}`)
	for addr, want := range map[string]string{
		"203.0.113.200": "pass no_match: none",
		"203.0.113.50":  "pass listed: none",
		"100.64.0.1":    "unknown firewall_decides: ip firewall_decides",
		"192.0.2.5":     "unknown firewall_decides: ip firewall_decides", // Permit and Deny
		"198.51.100.7":  "blocked blocked: ip blocked",                   // in a feed and in a country's list
		"203.0.113.60":  "blocked blocked: ip blocked",
	} {
		if got := at(addr); got != want {
			t.Errorf("%s:\n got %s\nwant %s", addr, got, want)
		}
	}
	if err := update.SetIPHoles(r.store, []update.IPHole{{Address: "203.0.113.60", Table: "pfB_Typed_v4", Expires: listedNow.Add(time.Hour).Unix()}}); err != nil {
		t.Fatal(err)
	}
	if got := at("203.0.113.60"); got != "pass listed: none" {
		t.Errorf("unlocked: %s", got)
	}
	r.set("ip-aggregate/deny/ipv4", map[string]any{"action": "alias_only", "listClass": "deny"}, "203.0.113.50")
	if got := at("203.0.113.50"); got != "unknown firewall_decides: ip firewall_decides" { // the administrator uses the combined set
		t.Errorf("in a combined set too: %s", got)
	}
	r.crowdSec.answers = &fakeBouncer{}
	if got := at("198.51.100.9"); got != "blocked blocked: ip blocked" {
		t.Errorf("banned by CrowdSec too: %s", got)
	}
	r.crowdSec.answers, r.crowdSec.flushed = nil, false
	if got := at("203.0.113.200"); got != "unknown unknown: ip unknown" {
		t.Errorf("CrowdSec's set not known: %s", got)
	}
	if got := at("192.0.2.9"); got != "blocked blocked: ip blocked" {
		t.Errorf("held by one set, CrowdSec's not known: %s", got)
	}
	r.crowdSec.flushed = true
	r.write("db/ip_lists.groups", `{"pfB_Abuse_v4":["deny/Abuse.A1_v4"],"pfB_Typed_v4":["deny/Abuse.Abuse_custom_v4 resolved"]}`)
	r.events.ListsChanged() // the last Update published it from domain names, whose addresses the administrator never typed
	if got := r.lookup(`{"addresses": ["203.0.113.60"]}`).Addresses[0].Sets[0].Feeds[0].Kind; got != "resolved" {
		t.Errorf("the kind of a Custom Source of a domain is %s, want resolved", got)
	}
	r.store = nil
	if got := at("203.0.113.200"); got != "unknown unknown: ip unknown" {
		t.Errorf("without sets: %s", got)
	}
	if got := simulate(r.lister, t, `{"target": "a.example"}`).short(); got != "dns unknown because=access; ip not_resolved" {
		t.Errorf("without pfB-DNS: %s", got)
	}
}

// Scenario (#4301): the lists judge a connection that comes in by the address it comes from, and by their rules for that direction.
func TestSimulateTrafficJudgesAConnectionThatComesInByItsSource(t *testing.T) {
	r := newListedRig(t)
	r.set("ip-set/In/ipv4", map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"ingress"}}, "203.0.113.50", "203.0.113.55")
	r.set("ip-set/Out/ipv4", map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"egress"}}, "203.0.113.60")
	r.set("ip-set/Known/ipv4", map[string]any{"action": "permit", "listClass": "permit", "direction": []string{"ingress"}}, "203.0.113.55")
	r.lists(map[string]string{"deny/Spam.S1_v4": "203.0.113.50"}, `{"pfB_In_v4":["deny/Spam.S1_v4"]}`)
	r.crowdSec.answers = &fakeBouncer{}
	from := func(client string) string {
		s := simulate(r.lister, t, `{"target": "203.0.113.60", "client": "`+client+`", "direction": "ingress"}`)
		if s.Input.Direction != "ingress" || s.Input.Target != "203.0.113.60" || s.Input.Client != client {
			t.Errorf("from %s: the input is %+v", client, s.Input)
		}
		seg := s.segment("ip_lists")
		var judged []struct{ Address string }
		asJSON(t, seg.Details, &judged)
		if len(judged) != 1 || judged[0].Address != client {
			t.Errorf("from %s: looked up %v", client, judged)
		}
		return string(seg.Status) + " " + seg.Code + ": " + s.short()
	}
	for client, want := range map[string]string{
		"203.0.113.200": "pass no_match: none", // the target's own list is for what goes out to it
		"203.0.113.50":  "blocked blocked: ip blocked",
		"203.0.113.55":  "unknown firewall_decides: ip firewall_decides",
		"203.0.113.60":  "pass listed: none",
		"198.51.100.9":  "blocked blocked: ip blocked",
	} {
		if got := from(client); got != want {
			t.Errorf("from %s:\n got %s\nwant %s", client, got, want)
		}
	}
	if s := simulate(r.lister, t, `{"target": "203.0.113.50"}`); s.Input.Direction != "egress" || s.segment("ip_lists").Code != "listed" {
		t.Errorf("without a direction: %+v", s)
	}
}

// Scenario (#4301): a connection that comes in is one between two addresses.
func TestSimulateTrafficNeedsBothEndsOfAConnectionThatComesIn(t *testing.T) {
	r := newListedRig(t)
	methods := map[string]method{}
	r.wrap(methods)
	for params, field := range map[string]string{
		`{"target": "192.0.2.9", "direction": "ingress"}`:                          "client",
		`{"target": "a.example", "client": "192.0.2.9", "direction": "ingress"}`:   "target",
		`{"target": "192.0.2.9", "client": "192.0.2.9", "direction": "in"}`:        "direction",
		`{"target": "2001:db8::9", "client": "192.0.2.9", "direction": "ingress"}`: "client",
	} {
		_, err := methods["SimulateTraffic"].call(t.Context(), []byte(params))
		var e *apiError
		if !errors.As(err, &e) || e.Code != codeInvalidArgument || len(e.FieldErrors) != 1 || e.FieldErrors[0].Field != field {
			t.Errorf("%s: %v", params, err)
		}
	}
}

// Scenario (#4300): a set that is not loaded yet leaves the verdict open only where it could change it, and one that is made for connections that come
// in never does.
func TestSimulateTrafficWeighsASetThatIsNotLoaded(t *testing.T) {
	for _, c := range []struct{ action, direction, free, blocked string }{
		{"deny", "ingress", "pass listed", "blocked blocked"},
		{"permit", "ingress", "pass listed", "blocked blocked"},
		{"match", "egress", "pass listed", "blocked blocked"},
		{"deny", "egress", "unknown unknown", "blocked blocked"},
		{"alias_only", "", "unknown unknown", "blocked blocked"},
		{"", "", "unknown unknown", "blocked blocked"}, // nor is it known what it is for
		{"permit", "egress", "unknown unknown", "unknown firewall_decides"},
	} {
		r := newListedRig(t)
		if _, err := r.store.Publish("ip-set/New/ipv4", []string{"203.0.113.77"}, map[string]any{"action": c.action, "listClass": "deny", "direction": strings.Fields(c.direction)}); err != nil {
			t.Fatal(err)
		}
		for addr, want := range map[string]string{"203.0.113.200": c.free, "192.0.2.9": c.blocked} {
			if s := simulate(r.lister, t, `{"target": "`+addr+`"}`).segment("ip_lists"); string(s.Status)+" "+s.Code != want {
				t.Errorf("%s with a %s %s set not loaded: %s %s, want %s", addr, c.action, c.direction, s.Status, s.Code, want)
			}
		}
	}
}

// Scenario (#4300): a client that the Resolver ACL keeps out is told so.
func TestSimulateTrafficDiagnosesTheResolverACL(t *testing.T) {
	ends := func(s dns.Segment, a dns.Answer) dns.Trace {
		s.ID, s.Details = dns.SegmentAnswer, a
		return dns.Trace{Name: "a.example", Type: "AAAA", Segments: []dns.Segment{s}}
	}
	var in simulatedInput
	asJSON(t, map[string]string{"client": "192.0.2.1"}, &in)
	for _, c := range []struct {
		trace dns.Trace
		want  string
	}{
		{ends(dns.Segment{Status: dns.Blocked, Code: "refused"}, dns.Answer{Rcode: "REFUSED"}), "dns refused; ip not_resolved"},
		{ends(dns.Segment{Status: dns.Blocked, Code: "no_reply"}, dns.Answer{}), "dns no_reply; ip not_resolved"},
	} {
		found := diagnose(&c.trace, in, dns.Segment{ID: segmentIPLists, Status: dns.Unknown, Code: "not_resolved"}, nil)
		var reply simulatedReply
		asJSON(t, map[string]any{"diagnosis": found}, &reply)
		if got := reply.short(); got != c.want {
			t.Errorf(" got %s\nwant %s", got, c.want)
		}
	}
}

// Scenario (#4300): input that is no traffic is refused, naming the field.
func TestSimulateTrafficRefusesWhatItCannotSimulate(t *testing.T) {
	r := newListedRig(t)
	methods := map[string]method{}
	r.wrap(methods)
	for params, field := range map[string]string{
		`{}`:                                           "target",
		`{"target": "a b"}`:                            "target",
		`{"target": "http://"}`:                        "target",
		`{"target": "http://a.example:port/"}`:         "target",
		`{"target": "192.0.2.0/24"}`:                   "target",
		`{"target": "fe80::1%em0"}`:                    "target",
		`{"target": "2001:db8::x/path"}`:               "target",
		`{"target": "2001:db8::1/64"}`:                 "target",
		`{"target": "999.1.1.1"}`:                      "target",
		`{"target": "http://127.1/"}`:                  "target",
		`{"target": "0x7f.0.0.0x1"}`:                   "target",
		`{"target": "192。0。2。9"}`:                      "target",
		`{"target": "192.0.2.9/33"}`:                   "target",
		`{"target": "http:/example.com"}`:              "target",
		`{"target": "https:"}`:                         "target",
		`{"target": "<script>"}`:                       "target",
		`{"target": "＜a＞.example"}`:                    "target",
		`{"target": "192.0.2.9／24"}`:                   "target",
		`{"target": "a＠b.example"}`:                    "target",
		`{"target": "free.example：443"}`:               "target",
		`{"target": "2001:db8::1/128"}`:                "target",
		`{"target": "a]b.example"}`:                    "target",
		`{"target": "a.example%2f"}`:                   "target",
		`{"target": "http://[fe80::1%25em0]/"}`:        "target",
		`{"target": "http://[2001:db8::1"}`:            "target",
		`{"target": "http://[2001:db8::1]x/"}`:         "target",
		`{"target": "a.example", "client": "x"}`:       "client",
		`{"target": "a.example", "listener": "x"}`:     "listener",
		`{"target": "a.example", "time": -1}`:          "time",
		`{"target": "a.example", "qtype": "NOPE"}`:     "qtype",
		`{"target": "a.example", "transport": "SCTP"}`: "transport",
	} {
		_, err := methods["SimulateTraffic"].call(t.Context(), []byte(params))
		var e *apiError
		if !errors.As(err, &e) || e.Code != codeInvalidArgument || len(e.FieldErrors) != 1 || e.FieldErrors[0].Field != field {
			t.Errorf("%s: %v", params, err)
		}
	}
}

// Scenario (#4300): the transport and the address asked decide the answer as they do for a client: Core says that it needs the address where it does.
func TestSimulateTrafficAsksAsTheClientDoes(t *testing.T) {
	r := newSimulatorRig(t)
	storeOwnSettings(t, r.state, 9, map[string]any{"dnsName": "fw.example", "ddr": true})
	if _, err := r.store.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.changed()
	own := func(more string) string {
		return r.simulate(`{"target": "_dns.resolver.arpa", "qtype": "SVCB"` + more + `}`).segment(dns.SegmentOwnAnswer).Code
	}
	waitFor(t, func() bool { return !slices.Contains([]string{"", "none"}, own("")) })
	for more, want := range map[string]string{"": "listener_needed", `, "listener": "127.0.0.1"`: "answered", `, "transport": "DoH"`: "answered"} {
		if got := own(more); got != want {
			t.Errorf("with %q: %s, want %s", more, got, want)
		}
	}
}

// Scenario (#4300): a simulation waits for its turn at the sets, which it shares with LookupListed, as long as its caller does.
func TestSimulateTrafficTakesItsTurn(t *testing.T) {
	r := newListedRig(t)
	methods := map[string]method{}
	r.wrap(methods)
	r.turn <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := methods["SimulateTraffic"].call(ctx, []byte(`{"target": "a.example"}`)); !errors.Is(err, context.Canceled) {
		t.Errorf("a simulation ran beside a lookup: %v", err)
	}
}

// Scenario (#4300): Core answers SimulateTraffic over its API, also in safe mode, where CrowdSec's set is not known.
func TestCoreAnswersSimulateTraffic(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
	c := startDNSCore(t, dir, nil, append(dnsOnlyFlags(t, dir), "--dns-only")...)
	defer c.stop()
	got := c.post("SimulateTraffic", `{"target": "blocked.example", "resolveUpstream": false}`)
	var reply simulatedReply
	if err := json.Unmarshal([]byte(got.body), &reply); err != nil || got.status != 200 || !strings.HasPrefix(reply.short(), "dns blocked policy=") {
		t.Fatalf("%d %s", got.status, got.body)
	}
	got = c.post("SimulateTraffic", `{"target": "192.0.2.9"}`)
	reply = simulatedReply{}
	if err := json.Unmarshal([]byte(got.body), &reply); err != nil || reply.short() != "ip unknown" {
		t.Fatalf("%d %s", got.status, got.body)
	}
}
