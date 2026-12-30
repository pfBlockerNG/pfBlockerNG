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
	"os"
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
	Solutions []struct {
		simulatedFinding
		Guardrails []struct {
			Code     string
			Policies []string
		}
	}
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

// short is the diagnosis and the solutions with their guardrails.
func (s simulatedReply) short() string {
	args := func(m map[string]string) (out string) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			out += " " + k + "=" + m[k]
		}
		return out
	}
	var found, solved []string
	for _, d := range s.Diagnosis {
		found = append(found, strings.TrimSpace(d.Layer+" "+d.Code)+args(d.Params))
	}
	for _, x := range s.Solutions {
		text := x.Layer + " " + x.Code + args(x.Params)
		for _, g := range x.Guardrails {
			text += strings.TrimSuffix(" !"+g.Code+":"+strings.Join(g.Policies, ","), ":")
		}
		solved = append(solved, text)
	}
	return strings.Join(found, "; ") + " > " + strings.Join(solved, "; ")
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
// knows of; each solution names the layer, the change and what to change, and the guardrails say what that change does not do.
func TestSimulateTrafficNamesTheLayersThatBlockAndTheirSolutions(t *testing.T) {
	r := newSimulatorRig(t)
	const base = clientpolicy.Baseline
	plain := func(target string) string { return fmt.Sprintf(`{"target": %q}`, target) }
	exempt := "ip exempt_address address=192.0.2.9"
	for _, c := range []struct{ params, want string }{
		{plain("free.example"), "none > "},
		{plain("203.0.113.200"), "none > "},
		{plain("blocked.example"), "dns blocked policy=" + base + " rule=blocked.example > dns allow_domain domain=blocked.example policy=" + base},
		{plain("listed.example"), "ip blocked > " + exempt},
		{plain("192.0.2.9"), "ip blocked > " + exempt},
		{plain("partly.example"), "ip some_blocked > " + exempt},
		{plain("both.example"), "dns blocked policy=" + base + " rule=both.example; ip blocked > dns allow_domain domain=both.example policy=" + base +
			" !ip_block_stays; " + exempt + " !dns_block_stays"},
		{plain("alias.example"), "dns cname_blocked name=tracker.example policy=" + base + " rule=tracker.example; ip blocked > dns allow_domain domain=alias.example policy=" + base +
			" !ip_block_stays; " + exempt + " !dns_block_stays"},
		{plain("two.example"), "ip some_blocked; ip firewall_decides > " + exempt},
		{plain("land.example"), "ip blocked > ip permit_address address=198.51.100.77 !rule_order"},
		{plain("gone.example"), "dns no_record rcode=NXDOMAIN > "},
		{`{"target": "free.example", "qtype": "AAAA"}`, "dns no_record rcode=NOERROR > "},
		{plain("broken.example"), "dns resolution_failed rcode=SERVFAIL; ip not_resolved > "},
		{plain("doh.example"), "dns safesearch policy=" + base + " rule=doh.example > dns turn_off feature=safeSearchDoh policy=" + base},
		{`{"target": "dual.example", "qtype": "AAAA"}`, "dns no_aaaa policy=" + base + " rule=dual.example > dns remove_no_aaaa_entry entry=dual.example policy=" + base},
		{`{"target": "a.dual6.example", "qtype": "AAAA"}`, "dns no_aaaa policy=" + base + " rule=.dual6.example > dns remove_no_aaaa_entry entry=.dual6.example policy=" + base},
		{`{"target": "v4.example", "qtype": "AAAA"}`, "dns no_aaaa policy=" + base + " rule=v4.example; dns no_record > "}, // it has no IPv6 to turn anything off for
		{plain("vanished.example"), "dns blocked policy=" + base + " rule=vanished.example; dns no_record > "},
		{`{"target": "blocked.example", "qtype": "TXT"}`, "dns blocked policy=" + base + " rule=blocked.example > dns allow_domain domain=blocked.example policy=" + base},
		{plain("bing.example"), "none > "}, // redirected, and reached
		{`{"target": "bing.example", "qtype": "AAAA"}`, "dns safesearch policy=" + base + " rule=bing.example > dns turn_off feature=safeSearch policy=" + base},
		{plain("kids.example"), "dns blocked policy=" + base + " rule=kids.example > dns allow_domain domain=kids.example policy=" + base},
		{kidAsks("kids.example"), "dns blocked policy=p.kids rule=kids.example > dns allow_domain domain=kids.example policy=p.kids !other_policies_no_effect:p.lan"}, // a feed's block: a Permit in Baseline lifts it too
		{kidAsks("typed.example"), "dns blocked policy=p.kids rule=typed.example > dns allow_domain domain=typed.example policy=p.kids !other_policies_no_effect:p.lan !later_permit_no_effect:" + base},
		{fmt.Sprintf(`{"target": "kids.example", "client": %q, "time": %d}`, otherAddr, evening.Unix()), "dns blocked policy=" + base + " rule=kids.example > dns allow_domain domain=kids.example policy=" + base +
			" !other_policies_no_effect:p.kids,p.lan"}, // the Schedule of p.kids is over
		{plain("typed.example"), "none > "},
		{`{"target": "mapped.example", "qtype": "AAAA"}`, "ip blocked > " + exempt}, // reached over IPv4
		{`{"target": "duck.example", "qtype": "AAAA"}`, "dns safesearch policy=" + base + " rule=duck.example > dns turn_off feature=safeSearch policy=" + base},
	} {
		if got := r.simulate(c.params).short(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.params, got, c.want)
		}
	}
}

// Scenario (#4300): each DNS solution, carried out, does unblock the domain, and an IP block found beside it stays.
func TestSimulateTrafficsDNSSolutionsWork(t *testing.T) {
	r := newSimulatorRig(t)
	dnsBlocks := func(params string) bool {
		return slices.ContainsFunc(r.simulate(params).Diagnosis, func(d simulatedFinding) bool { return d.Layer == "dns" })
	}
	all := []string{`{"target": "blocked.example"}`, `{"target": "alias.example"}`, `{"target": "both.example"}`, kidAsks("kids.example"), kidAsks("typed.example")}
	for _, p := range all {
		if !dnsBlocks(p) {
			t.Errorf("%s is not blocked, so this test shows nothing", p)
		}
	}
	allow := []string{"blocked.example", "alias.example", "both.example", "kids.example"}
	for _, c := range []struct{ deny, asked, solution string }{
		{".typed.example", "www.typed.example", "allow_domain domain=www.typed.example"},
		{".typed.example", "typed.example", "allow_domain domain=typed.example"},
	} { // to take a whole subtree out for one name would open its siblings
		r.build(nil, nil, c.deny)
		r.publish()
		if got := r.simulate(kidAsks(c.asked)).short(); !strings.HasPrefix(got, "dns blocked policy=p.kids rule=typed.example > dns "+c.solution+" policy=p.kids") {
			t.Errorf("Deny %s, %s asked: %s", c.deny, c.asked, got)
		}
		r.build(nil, []string{c.asked}, c.deny)
		r.publish()
		if dnsBlocks(kidAsks(c.asked)) {
			t.Errorf("Deny %s: %s is blocked still, though permitted", c.deny, c.asked)
		}
	}
	r.build(nil, nil, ".zip", "tracker.example")
	r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "Patterns", Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Content: "regex", Rows: []string{"000001 ^wpad$"}})
	r.publish()
	for params, want := range map[string]string{ // the settings take a single label with a leading dot alone
		`{"target": "http://wpad/"}`: "dns allow_domain domain=.wpad policy=" + clientpolicy.Baseline,
		kidAsks("zip"):               "dns allow_domain domain=.zip policy=p.kids",
		kidAsks("alias.example"):     "dns allow_domain domain=alias.example policy=p.kids", // its CNAME target is denied
	} {
		if got := r.simulate(params).short(); !strings.Contains(got, "> "+want) {
			t.Errorf("%s: %s, want %s", params, got, want)
		}
	}
	r.build(nil, nil) // SafeSearch of a policy: a Permit in Baseline does not change it
	r.layers[0].Set.SafeSearch = r.set.SafeSearch
	r.publish()
	if got, want := r.simulate(kidAsks("doh.example")).short(), "turn_off feature=safeSearchDoh policy=p.kids !other_policies_no_effect:p.lan !later_permit_no_effect:"+clientpolicy.Baseline; !strings.Contains(got, want) {
		t.Errorf("SafeSearch of p.kids: %s, want %s", got, want)
	}
	r.build([]string{".wpad"}, nil)
	r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "Patterns", Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Content: "regex", Rows: []string{"000001 ^wpad$"}})
	r.publish()
	if dnsBlocks(`{"target": "http://wpad/"}`) {
		t.Error("wpad is blocked still, though .wpad is permitted")
	}
	r.build(allow, nil)
	r.publish()
	for _, p := range all {
		if got := dnsBlocks(p); got { // the block of a feed in p.kids too
			t.Errorf("with the domains allowed in Baseline: %s is blocked still", p)
		}
	}
	r.build(nil, allow)
	r.publish()
	if dnsBlocks(kidAsks("kids.example")) {
		t.Error("allowed in p.kids: still blocked")
	}
	if !dnsBlocks(`{"target": "kids.example"}`) {
		t.Error("a change to p.kids unblocked a client it does not apply to")
	}
	if got := r.simulate(kidAsks("both.example")).short(); !strings.HasPrefix(got, "ip blocked > ") {
		t.Errorf("allowed in DNS alone: %s", got)
	}
}

// Scenario (#4300): a temporary lock is named by its own domain, which can be above the name asked, or be the name whose CNAME target is blocked;
// once it ends the name is not blocked.
func TestSimulateTrafficNamesTheLockToEnd(t *testing.T) {
	r := newSimulatorRig(t)
	r.build([]string{".blocked.example", "alias.example"}, nil)
	r.set.Feeds[0].Rows = append(r.set.Feeds[0].Rows, "sub.blocked.example")
	r.publish()
	for _, c := range []struct{ lock, asked string }{{"blocked.example", "sub.blocked.example"}, {"blocked.example", "blocked.example"}, {"alias.example", "alias.example"}, {"tracker.example", "alias.example"}} {
		params := fmt.Sprintf(`{"target": %q}`, c.asked)
		if got := r.simulate(params).short(); strings.Contains(got, "dns") {
			t.Errorf("%s without a lock: %s", c.asked, got)
		}
		r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: c.lock, Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
		if got := r.simulate(params).short(); !strings.Contains(got, "> dns end_lock domain="+c.lock) {
			t.Errorf("%s with %s locked: %s", c.asked, c.lock, got)
		}
		r.h.gateway.SetUnlocks(nil)
	}
	r.build(nil, nil)
	r.layers[0].Set.Feeds = []dnsbl.Feed{ownRules("permit", "kids.example")} // p.kids permits what Baseline alone lists
	r.publish()
	if got := r.simulate(kidAsks("kids.example")).short(); got != "none > " {
		t.Errorf("permitted before Baseline: %s, want none", got)
	}
	r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: "kids.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
	if got := r.simulate(kidAsks("kids.example")).short(); !strings.HasSuffix(got, "> dns end_lock domain=kids.example") {
		t.Errorf("a lock on what p.kids permits and Baseline blocks: %s, want end_lock", got)
	}
	for _, c := range []struct { // p.kids lists kids.example, and what a lock on it takes away would allow it, or would not
		what, want string
		edit       func(kids *decider.Layer)
		permits    []string // in Baseline
	}{
		{"a permit in Baseline", "end_lock domain=kids.example", func(*decider.Layer) {}, []string{"kids.example"}},
		{"a feed's exception, against a Deny", "allow_domain domain=kids.example policy=p.kids", func(kids *decider.Layer) {
			kids.Set.Feeds[0].Rows = []string{"@@||kids.example^"}
			kids.Set.Feeds = append(kids.Set.Feeds, ownRules("", "kids.example"))
		}, nil},
	} {
		r.build(c.permits, nil)
		c.edit(&r.layers[0])
		r.publish()
		r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: "kids.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
		if got := r.simulate(kidAsks("kids.example")).short(); !strings.Contains(got, "> dns "+c.want) {
			t.Errorf("a lock on %s: %s, want %s", c.what, got, c.want)
		}
	}
	for _, c := range []struct { // a lock on what would not allow the blocked target far.example leads to
		locked, policy string
		edit           func(kids *decider.Layer)
	}{
		{"near.example", clientpolicy.Baseline, func(kids *decider.Layer) { kids.Set.Feeds = append(kids.Set.Feeds, ownRules("permit", "near.example")) }}, // a target before it
		{"far.example", "p.kids", func(kids *decider.Layer) {
			kids.Set.Top1mEnabled, kids.Set.Top1m = true, []string{"far.example"}
			kids.Set.Feeds = append(kids.Set.Feeds, ownRules("", "tracker.example"))
		}},
	} {
		r.build(nil, nil)
		c.edit(&r.layers[0])
		r.publish()
		r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: c.locked, Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
		if got, want := r.simulate(kidAsks("far.example")).short(), "> dns allow_domain domain=far.example policy="+c.policy; !strings.Contains(got, want) {
			t.Errorf("with %s locked: %s, want %s", c.locked, got, want)
		}
	}
	r.build(nil, nil) // the lock takes a feed's exception away in p.kids, and what blocks alias.example's target is the user's in Baseline (issue #6096)
	r.layers[0].Set.Feeds[0].Rows = []string{"tracker.example", "@@||tracker.example^"}
	r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Rows: []string{"tracker.example"}})
	r.publish()
	r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: "tracker.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
	if got, want := r.simulate(kidAsks("alias.example")).short(), "> dns allow_domain domain=alias.example policy="+clientpolicy.Baseline; !strings.Contains(got, want) {
		t.Errorf("a lock on what the user blocks in Baseline: %s, want %s", got, want)
	}
	for _, c := range []struct { // the lock on alias.example's target takes away what another layer's permit of the name asked covers
		what, want string
		edit       func()
	}{
		{"p.kids permits, Baseline's feed lists", "end_lock domain=tracker.example", func() { r.layers[0].Set.Feeds = append(r.layers[0].Set.Feeds, ownRules("permit", "alias.example")) }},
		{"Baseline permits, p.kids lists", "end_lock domain=tracker.example", func() {
			r.set.Feeds = append(r.set.Feeds, ownRules("permit", "alias.example"))
			r.layers[0].Set.Feeds[0].Rows = []string{"tracker.example"}
		}},
		{"p.kids permits, the user blocks in Baseline", "end_lock domain=tracker.example", func() {
			r.layers[0].Set.Feeds = append(r.layers[0].Set.Feeds, ownRules("permit", "alias.example")) // it ends the layers for the name asked
			r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Rows: []string{"tracker.example"}})
		}},
		{"the user blocks in p.kids and permits in Baseline", "allow_domain domain=alias.example policy=p.kids", func() {
			r.set.Feeds = append(r.set.Feeds, ownRules("permit", "tracker.example"))
			r.layers[0].Set.Feeds = append(r.layers[0].Set.Feeds, ownRules("", "tracker.example"))
		}},
		{"TOP1M of p.kids has the name, its feed the target", "allow_domain domain=alias.example policy=p.kids", func() { // in its own layer TOP1M does not cover the target
			r.layers[0].Set.Top1mEnabled, r.layers[0].Set.Top1m, r.layers[0].Set.Feeds[0].Rows = true, []string{"alias.example"}, []string{"tracker.example"}
		}},
		{"p.kids has a feed's exception, the user blocks in Baseline", "allow_domain domain=alias.example policy=" + clientpolicy.Baseline, func() {
			r.layers[0].Set.Feeds[0].Rows = []string{"@@||alias.example^"}
			r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Rows: []string{"tracker.example"}})
		}},
	} {
		r.h.gateway.SetUnlocks(nil)
		r.build(nil, nil)
		c.edit()
		r.publish()
		r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: "tracker.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
		if got := r.simulate(kidAsks("alias.example")).short(); !strings.Contains(got, "> dns "+c.want) {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
	r.h.gateway.SetUnlocks([]dnsbl.Unlock{{Domain: "both.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix(), Lock: true}})
	want := "> dns allow_domain domain=both.example policy=" + clientpolicy.Baseline + " !lock_stays" // nothing allows it: the lock alone does not block
	if got := r.simulate(`{"target": "both.example"}`).short(); !strings.Contains(got, want) {
		t.Errorf("listed and locked: %s, want %s", got, want)
	}
}

// Scenario (#4300): a client that may be a User known by its MAC address is not told that nothing blocks, nor what to change.
func TestSimulateTrafficOfAClientThatIsNotKnown(t *testing.T) {
	r := newSimulatorRig(t)
	waitFor(t, func() bool { return r.h.clients.Load().policies.NeedsMAC() })
	for _, name := range []string{"free.example", "blocked.example"} {
		if got := r.simulate(fmt.Sprintf(`{"target": %q, "client": "198.51.100.5"}`, name)).short(); got != "dns unknown because=clients > " {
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
	if got := r.simulate(`{"target": "partly.example"}`).short(); got != "ip some_blocked; ip unknown > ip exempt_address address=192.0.2.9" {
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
		"dns blocked policy="+clientpolicy.Baseline+" rule=both.example; ip not_resolved > dns allow_domain domain=both.example policy="+clientpolicy.Baseline {
		t.Errorf("a blocked name, nothing resolved: %+v, %s, %d queries", s, got.short(), len(r.asked))
	}
	if got := r.simulate(`{"target": "free.example", "resolveUpstream": false}`).short(); got != "dns unknown because=resolution; ip not_resolved > " {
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
		"203.0.113.200": "pass no_match: none > ",
		"203.0.113.50":  "pass listed: none > ",
		"100.64.0.1":    "unknown firewall_decides: ip firewall_decides > ",
		"192.0.2.5":     "unknown firewall_decides: ip firewall_decides > ",                                 // Permit and Deny
		"198.51.100.7":  "blocked blocked: ip blocked > ip permit_address address=198.51.100.7 !rule_order", // in a feed and in a country's list
		"203.0.113.60":  "blocked blocked: ip blocked > ip remove_custom_entry address=203.0.113.60 entry=203.0.113.60 feed=Abuse_custom_v4 table=pfB_Typed_v4",
	} {
		if got := at(addr); got != want {
			t.Errorf("%s:\n got %s\nwant %s", addr, got, want)
		}
	}
	if err := update.SetIPHoles(r.store, []update.IPHole{{Address: "203.0.113.60", Table: "pfB_Typed_v4", Expires: listedNow.Add(time.Hour).Unix()}}); err != nil {
		t.Fatal(err)
	}
	if got := at("203.0.113.60"); got != "pass listed: none > " {
		t.Errorf("unlocked: %s", got)
	}
	r.set("ip-aggregate/deny/ipv4", map[string]any{"action": "alias_only", "listClass": "deny"}, "203.0.113.50")
	if got := at("203.0.113.50"); got != "unknown firewall_decides: ip firewall_decides > " { // the administrator uses the combined set
		t.Errorf("in a combined set too: %s", got)
	}
	r.crowdSec.answers = &fakeBouncer{}
	if got := at("198.51.100.9"); got != "blocked blocked: ip blocked > ip permit_address address=198.51.100.9 !rule_order; ip end_crowdsec_decision address=198.51.100.9 entry=198.51.100.0/24 table=crowdsec_v4" {
		t.Errorf("banned by CrowdSec too: %s", got)
	}
	r.crowdSec.answers, r.crowdSec.flushed = nil, false
	if got := at("203.0.113.200"); got != "unknown unknown: ip unknown > " {
		t.Errorf("CrowdSec's set not known: %s", got)
	}
	if got := at("192.0.2.9"); !strings.HasPrefix(got, "blocked blocked: ip blocked > ") {
		t.Errorf("held by one set, CrowdSec's not known: %s", got)
	}
	r.crowdSec.flushed = true
	events := r.events
	r.events = nil
	if got := at("192.0.2.9"); got != "blocked blocked: ip blocked > " {
		t.Errorf("without the feeds, on which the change depends: %s", got)
	}
	r.events = events
	r.write("db/ip_lists.reputation", "damaged")
	r.events.ListsChanged()
	if got := at("192.0.2.9"); got != "blocked blocked: ip blocked > " {
		t.Errorf("in a list, while the lists cannot be read whole: %s, want no change", got)
	}
	if err := os.Remove(filepath.Join(r.dir, "db", "ip_lists.reputation")); err != nil {
		t.Fatal(err)
	}
	r.events.ListsChanged()
	abuse := func(kind string) {
		t.Helper()
		r.write("db/ip_lists.groups", `{"pfB_Abuse_v4":["deny/Abuse.A1_v4"],"pfB_Typed_v4":["deny/Abuse.Abuse_custom_v4 `+kind+`"]}`)
		r.events.ListsChanged()
	}
	gone := func() {
		t.Helper()
		r.backend.mu.Lock()
		feeds := r.backend.values["feeds/ipv4"]["feeds"].([]any)
		r.backend.values["feeds/ipv4"]["feeds"] = slices.DeleteFunc(feeds, func(f any) bool { return f.(map[string]any)["name"] == "Abuse_custom" })
		group := r.backend.values["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)
		group["entries"] = slices.DeleteFunc(group["entries"].([]any), func(e any) bool { return e.(map[string]any)["ref"] == feedID("Abuse_custom") })
		r.backend.mu.Unlock()
		if _, err := r.settings.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	abuse("resolved") // the last Update published it from domain names, whose addresses the administrator never typed
	if err := update.SetIPHoles(r.store, nil); err != nil {
		t.Fatal(err)
	}
	if got := at("203.0.113.60"); got != "blocked blocked: ip blocked > ip exempt_address address=203.0.113.60" {
		t.Errorf("a Custom Source of a domain: %s", got)
	}
	if got := r.lookup(`{"addresses": ["203.0.113.60"]}`).Addresses[0].Sets[0].Feeds[0].Kind; got != "resolved" {
		t.Errorf("the kind of a Custom Source of a domain is %s, want resolved", got)
	}
	gone()
	if got := at("203.0.113.60"); got != "blocked blocked: ip blocked > ip exempt_address address=203.0.113.60" {
		t.Errorf("a Custom Source of a domain, removed since the last Update: %s", got)
	}
	abuse("typed")
	if got, want := at("203.0.113.60"), "blocked blocked: ip blocked > ip remove_custom_entry address=203.0.113.60"; !strings.HasPrefix(got, want) {
		t.Errorf("a Custom Source removed since the last Update: %s, want %s still", got, want)
	}
	r.store = nil
	if got := at("203.0.113.200"); got != "unknown unknown: ip unknown > " {
		t.Errorf("without sets: %s", got)
	}
	if got := simulate(r.lister, t, `{"target": "a.example"}`).short(); got != "dns unknown because=access; ip not_resolved > " {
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
		"203.0.113.200": "pass no_match: none > ", // the target's own list is for what goes out to it
		"203.0.113.50":  "blocked blocked: ip blocked > ip exempt_address address=203.0.113.50",
		"203.0.113.55":  "unknown firewall_decides: ip firewall_decides > ",
		"203.0.113.60":  "pass listed: none > ",
		"198.51.100.9":  "blocked blocked: ip blocked > ip end_crowdsec_decision address=198.51.100.9 entry=198.51.100.0/24 table=crowdsec_v4",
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

// Scenario (#4300): what opens an address depends on why its set holds it, and is named once for all the sets and only for what is blocked: an Exempt group
// for the /24 that Reputation blocks as a whole, a Permit where the set is no list that an Exempt group opens.
func TestSimulateTrafficNamesEachIPChangeOnce(t *testing.T) {
	r := newListedRig(t)
	short := func(addr string) string { return simulate(r.lister, t, `{"target": "`+addr+`"}`).short() }
	out := map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"egress"}}
	r.set("ip-set/Twice/ipv4", out, "192.0.2.9", "203.0.113.70")
	r.set("ip-set/In/ipv4", map[string]any{"action": "permit", "listClass": "permit", "direction": []string{"ingress"}}, "192.0.2.9", "203.0.113.90")
	r.set("ip-set/Inverted/ipv4", map[string]any{"action": "deny", "listClass": "native", "direction": []string{"egress"}}, "203.0.113.80")
	r.write("db/ip_lists.reputation", `{"pfB_Abuse_v4":{"networks":["198.51.100.0/24"],"entries":{"A1_v4":["198.51.100.7"]}}}`)
	r.lists(map[string]string{"deny/Abuse.A1_v4": "192.0.2.0/25 198.51.100.0/24", "deny/Abuse.Land_v4": "", "deny/Spam.S1_v4": "192.0.2.9",
		"native/Own.N1_v4": "203.0.113.80"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Land_v4"],"pfB_Twice_v4":["deny/Spam.S1_v4"],"pfB_Inverted_v4":["native/Own.N1_v4"]}`)
	for addr, want := range map[string]string{
		"192.0.2.9":    "ip blocked > ip exempt_address address=192.0.2.9", // two Deny sets, and a Permit for what comes in
		"198.51.100.8": "ip blocked > ip exempt_address address=198.51.100.8",
		"203.0.113.70": "ip blocked > ", // in no list that is published now: an Update dropped it, and is not applied yet
		"203.0.113.80": "ip blocked > ip permit_address address=203.0.113.80 !rule_order",
		"203.0.113.90": "none > ",
	} {
		if got := short(addr); got != want {
			t.Errorf("%s:\n got %s\nwant %s", addr, got, want)
		}
	}
	r.write("db/ip_lists.reputation", `{"pfB_Abuse_v4":{"networks":["198.51.100.0/24"],"entries":{"Abuse_custom_v4":["198.51.100.7"]}}}`)
	r.lists(map[string]string{"deny/Abuse.A1_v4": "", "deny/Abuse.Abuse_custom_v4": "198.51.100.0/24"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Abuse_custom_v4 typed"]}`)
	for addr, want := range map[string]string{ // the administrator typed 198.51.100.7, and Reputation made it the /24
		"198.51.100.8": "ip blocked > ip exempt_address address=198.51.100.8",
		"198.51.100.7": "ip blocked > ip remove_custom_entry address=198.51.100.7 entry=198.51.100.7 feed=Abuse_custom_v4 table=pfB_Abuse_v4; ip exempt_address address=198.51.100.7",
	} {
		if got := short(addr); got != want {
			t.Errorf("%s, of a Custom Source with Reputation:\n got %s\nwant %s", addr, got, want)
		}
	}
	r.lists(map[string]string{"deny/Abuse.Abuse_custom_v4": "198.51.100.0/29 198.51.100.9 198.51.100.10/31 198.51.100.12/30 " +
		"198.51.100.16/28 198.51.100.32/27 198.51.100.64/26 198.51.100.128/25"}, `{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Abuse_custom_v4 typed"]}`)
	for addr, want := range map[string]string{ // once an Exempt group opened 198.51.100.8, the /24 is in pieces that nobody typed either
		"198.51.100.200": "ip blocked > ip exempt_address address=198.51.100.200",
		"198.51.100.7":   "ip blocked > ip remove_custom_entry address=198.51.100.7 entry=198.51.100.7 feed=Abuse_custom_v4 table=pfB_Abuse_v4; ip exempt_address address=198.51.100.7",
	} {
		if got := short(addr); got != want {
			t.Errorf("%s, of a /24 in pieces:\n got %s\nwant %s", addr, got, want)
		}
	}
	r.write("db/ip_lists.reputation", `{"pfB_Abuse_v4":{"networks":["198.51.100.0/24"],"entries":{"A1_v4":["198.51.100.7"],"Abuse_custom_v4":["198.51.100.0/26","198.51.100.65"]}}}`)
	r.lists(map[string]string{"deny/Abuse.A1_v4": "198.51.100.0/24", "deny/Abuse.Abuse_custom_v4": "198.51.100.0/26 198.51.100.65"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Abuse_custom_v4 typed"]}`)
	for addr, entry := range map[string]string{"198.51.100.7": "198.51.100.0/26", "198.51.100.65": "198.51.100.65"} { // both typed, beside the /24 of another list
		want := "ip blocked > ip remove_custom_entry address=" + addr + " entry=" + entry + " feed=Abuse_custom_v4 table=pfB_Abuse_v4; ip exempt_address address=" + addr
		if got := short(addr); got != want {
			t.Errorf("%s, typed beside a /24 of Reputation:\n got %s\nwant %s", addr, got, want)
		}
	}
	r.lists(map[string]string{"deny/Abuse.Abuse_custom_v4": "198.51.100.0/25"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Abuse_custom_v4 typed"]}`)
	want := "ip blocked > ip remove_custom_entry address=198.51.100.7 entry=198.51.100.0/26 feed=Abuse_custom_v4 table=pfB_Abuse_v4; ip exempt_address address=198.51.100.7"
	if got := short("198.51.100.7"); got != want { // Aggregation made the /25 of what was typed
		t.Errorf("a typed network that was aggregated:\n got %s\nwant %s", got, want)
	}
	r.lists(map[string]string{"deny/Abuse.A1_v4": "", "deny/Abuse.Abuse_custom_v4": "198.51.100.0/24"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Abuse_custom_v4 typed"]}`)
	if got := short("198.51.100.7"); got != want { // De-Duplication left the /24 to the Custom Source
		t.Errorf("a typed network in a list that has the /24 itself:\n got %s\nwant %s", got, want)
	}
}

// Scenario (#4300): a client that the Resolver ACL keeps out is told so, and that the ACL is what to change.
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
		{ends(dns.Segment{Status: dns.Blocked, Code: "refused"}, dns.Answer{Rcode: "REFUSED"}), "dns refused; ip not_resolved > dns allow_client client=192.0.2.1"},
		{ends(dns.Segment{Status: dns.Blocked, Code: "no_reply"}, dns.Answer{}), "dns no_reply; ip not_resolved > dns allow_client client=192.0.2.1"},
	} {
		found, solutions := diagnose(&c.trace, false, in, dns.Segment{ID: segmentIPLists, Status: dns.Unknown, Code: "not_resolved"}, nil)
		var reply simulatedReply
		asJSON(t, map[string]any{"diagnosis": found, "solutions": solutions}, &reply)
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
	if err := json.Unmarshal([]byte(got.body), &reply); err != nil || reply.short() != "ip unknown > " {
		t.Fatalf("%d %s", got.status, got.body)
	}
}
