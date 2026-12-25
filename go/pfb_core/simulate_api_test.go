package main

import (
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
	"typed.example": "203.0.113.200", "land.example": "198.51.100.77", "good.example": "192.0.2.5", "a.badtld": "203.0.113.200",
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
	r.build(dnsbl.Set{}, dnsbl.Set{}, []string{"typed.example"})
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.publish()
	r.becomes(otherAddr, working, "p.kids")
	return r
}

// build has Baseline and the policy p.kids block, with what kids and base add; an Update puts it in force.
func (r *simulatorRig) build(base, kids dnsbl.Set, deny []string) {
	dnsValues, policy := r.h.dnsSettings()
	dnsValues["cnameValidation"] = true
	kids.BuiltinLogFlag = "1"
	kids.Feeds = []dnsbl.Feed{{Name: "Kids", Group: "DNSBL_Kids", LogFlag: "1", Mode: "deny", Provenance: "feed", Rows: []string{"kids.example"}}}
	r.layers = []decider.Layer{{ID: "p.kids", DNS: dnsValues, Policy: policy, Set: kids, Deny: deny}}
	r.set = blockingSet("blocked.example", "both.example", "tracker.example", "kids.example")
	r.set.Whitelist, r.set.SafeSearch = base.Whitelist, []dnsbl.SafeSearch{{Host: "doh.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"}}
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
				} else if q.Type == dnsmessage.TypeA {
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

type simulatedReply struct {
	Input struct {
		Kind, Target, Client, Qtype, Transport, Listener string
		Time                                             int64
		ResolveUpstream                                  bool
	}
	Segments  []dns.Segment
	Diagnosis []struct {
		Layer, Code string
		Params      map[string]string
	}
	Solutions []struct {
		Layer, Code string
		Params      map[string]string
		Guardrails  []struct {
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

// in short: the diagnosis and the solutions with their guardrails.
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
	kid := func(target string) string {
		return fmt.Sprintf(`{"target": %q, "client": %q, "time": %d}`, target, otherAddr, working.Unix())
	}
	plain := func(target string) string { return fmt.Sprintf(`{"target": %q}`, target) }
	suppress := "ip suppress_address address=192.0.2.9"
	for _, c := range []struct{ params, want string }{
		{plain("free.example"), "none > "},
		{plain("203.0.113.200"), "none > "},
		{plain("blocked.example"), "dns blocked policy=" + base + " rule=blocked.example > dns allow_domain domain=blocked.example policy=" + base},
		{plain("listed.example"), "ip blocked > " + suppress},
		{plain("192.0.2.9"), "ip blocked > " + suppress},
		{plain("partly.example"), "ip some_blocked > " + suppress},
		{plain("both.example"), "dns blocked policy=" + base + " rule=both.example; ip blocked > dns allow_domain domain=both.example policy=" + base +
			" !ip_block_stays; " + suppress + " !dns_block_stays"},
		{plain("alias.example"), "dns cname_blocked name=tracker.example policy=" + base + " rule=tracker.example; ip blocked > dns allow_domain domain=alias.example policy=" + base +
			" !ip_block_stays; " + suppress + " !dns_block_stays"},
		{plain("land.example"), "ip blocked > ip permit_address address=198.51.100.77 !rule_order"},
		{plain("gone.example"), "dns no_record rcode=NXDOMAIN > "},
		{`{"target": "free.example", "qtype": "AAAA"}`, "dns no_record rcode=NOERROR > "},
		{plain("broken.example"), "dns resolution_failed rcode=SERVFAIL > "},
		{plain("doh.example"), "dns blocked policy=" + base + " rule=doh.example > dns turn_off feature=safeSearchDoh policy=" + base},
		{plain("kids.example"), "dns blocked policy=" + base + " rule=kids.example > dns allow_domain domain=kids.example policy=" + base},
		{kid("kids.example"), "dns blocked policy=p.kids rule=kids.example > dns allow_domain domain=kids.example policy=p.kids !other_policies_no_effect:p.lan !later_permit_no_effect:" + base},
		{kid("typed.example"), "dns blocked policy=p.kids rule=typed.example > dns remove_deny entry=typed.example policy=p.kids !other_policies_no_effect:p.lan !later_permit_no_effect:" + base},
		{plain("typed.example"), "none > "},
	} {
		if got := r.simulate(c.params).short(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.params, got, c.want)
		}
	}
}

// Scenario (#4300): each DNS solution, carried out, does unblock the domain, and an IP block found beside it stays.
func TestSimulateTrafficsDNSSolutionsWork(t *testing.T) {
	r := newSimulatorRig(t)
	kid := func(target string) string {
		return fmt.Sprintf(`{"target": %q, "client": %q, "time": %d}`, target, otherAddr, working.Unix())
	}
	dnsBlocks := func(params string) bool {
		return slices.ContainsFunc(r.simulate(params).Diagnosis, func(d struct {
			Layer, Code string
			Params      map[string]string
		}) bool {
			return d.Layer == "dns"
		})
	}
	all := []string{`{"target": "blocked.example"}`, `{"target": "alias.example"}`, `{"target": "both.example"}`, kid("kids.example"), kid("typed.example")}
	for _, p := range all {
		if !dnsBlocks(p) {
			t.Errorf("%s is not blocked, so this test shows nothing", p)
		}
	}
	allow := []string{"blocked.example", "alias.example", "both.example", "kids.example"}
	r.build(dnsbl.Set{Whitelist: allow}, dnsbl.Set{}, nil)
	r.publish()
	for i, p := range all {
		if got := dnsBlocks(p); got != (i == 3) { // Baseline's Permit does nothing against p.kids
			t.Errorf("with the domains allowed in Baseline: %s blocked: %t", p, got)
		}
	}
	r.build(dnsbl.Set{}, dnsbl.Set{Whitelist: allow}, nil)
	r.publish()
	if dnsBlocks(kid("kids.example")) {
		t.Error("allowed in p.kids: still blocked")
	}
	if !dnsBlocks(`{"target": "kids.example"}`) {
		t.Error("a change to p.kids unblocked a client it does not apply to")
	}
	if got := r.simulate(kid("both.example")).short(); !strings.HasPrefix(got, "ip blocked > ") {
		t.Errorf("allowed in DNS alone: %s", got)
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
		Sets                  []struct{ Table, State string }
	}
	details := func(s simulatedReply) (out []address) {
		asJSON(t, s.segment("ip_lists").Details, &out)
		return out
	}
	got := r.simulate(`{"target": "HTTPS://user:secret@Partly.Example.:8443/a?b=c", "transport": "TCP", "listener": "192.0.2.1", "time": 5}`)
	if ids(got) != "access own_answer clients layers resolution cname answer ip_lists firewall" {
		t.Errorf("the steps are %s", ids(got))
	}
	if in := got.Input; in.Kind != "domain" || in.Target != "partly.example" || in.Qtype != "A" || in.Transport != "TCP" || in.Listener != "192.0.2.1" || in.Time != 5 || !in.ResolveUpstream {
		t.Errorf("the input is %+v", in)
	}
	if s := got.segment("ip_lists"); s.Status != dns.Alert || s.Code != "some_blocked" {
		t.Errorf("the IP lists: %+v", s)
	}
	if d := details(got); len(d) != 2 || d[0].Address != "192.0.2.9" || d[0].Status != "blocked" || d[0].Sets[0].Table != "pfB_Abuse_v4" || d[1].Status != "pass" || d[1].Code != "no_match" {
		t.Errorf("the addresses: %+v", d)
	}
	if f := got.Segments[len(got.Segments)-1]; f.Status != dns.Unknown || f.Code != "platform" {
		t.Errorf("the firewall's step: %+v", f)
	}
	for target, want := range map[string]string{"192.0.2.9": "192.0.2.9", "https://192.0.2.9/x": "192.0.2.9", "::ffff:192.0.2.9": "192.0.2.9", "http://[2001:db8::1]:80/": "2001:db8::1", "2001:DB8::1": "2001:db8::1"} {
		got := r.simulate(fmt.Sprintf(`{"target": %q}`, target))
		if ids(got) != "ip_lists firewall" || got.Input.Kind != "address" || got.Input.Target != want || details(got)[0].Address != want || got.segment("ip_lists").Code != "blocked" {
			t.Errorf("%s: %+v", target, got)
		}
	}
	if got := r.simulate(`{"target": "bücher.example/path"}`).Input.Target; got != "xn--bcher-kva.example" {
		t.Errorf("an IDN: %s", got)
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
		"dns blocked policy="+clientpolicy.Baseline+" rule=both.example; ip unknown > dns allow_domain domain=both.example policy="+clientpolicy.Baseline {
		t.Errorf("a blocked name, nothing resolved: %+v, %s, %d queries", s, got.short(), len(r.asked))
	}
	if got := r.simulate(`{"target": "free.example", "resolveUpstream": false}`).short(); got != "dns unknown because=resolution; ip unknown > " {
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
	r.lists(map[string]string{"deny/A1_v4": "192.0.2.0/25", "deny/Land_v4": "198.51.100.0/24", "deny/Abuse_custom_v4": "203.0.113.60 192.0.2.5", "deny/S1_v4": "192.0.2.5"},
		`{"pfB_Abuse_v4":["deny/A1_v4","deny/Land_v4"],"pfB_Typed_v4":["deny/Abuse_custom_v4"],"pfB_Spam_v4":["deny/S1_v4"]}`)
	for addr, want := range map[string]string{
		"203.0.113.200": "pass no_match: none > ",
		"203.0.113.50":  "pass listed: none > ",
		"100.64.0.1":    "unknown firewall_decides: ip firewall_decides > ",
		"192.0.2.5":     "unknown firewall_decides: ip firewall_decides > ", // Permit and Deny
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
	r.crowdSec.answers = &fakeBouncer{}
	if got := at("198.51.100.9"); got != "blocked blocked: ip blocked > ip permit_address address=198.51.100.9 !rule_order; ip end_crowdsec_decision address=198.51.100.9 entry=198.51.100.0/24 table=crowdsec_v4" {
		t.Errorf("banned by CrowdSec too: %s", got)
	}
	r.crowdSec.answers, r.crowdSec.flushed = nil, false
	if got := at("203.0.113.200"); got != "unknown unknown: ip unknown > " {
		t.Errorf("CrowdSec's set not known: %s", got)
	}
	r.crowdSec.flushed = true
	r.backend.mu.Lock()
	r.backend.values["ingest"]["suppression"] = false
	r.backend.mu.Unlock()
	if _, err := r.settings.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := at("192.0.2.9"); got != "blocked blocked: ip blocked > ip permit_address address=192.0.2.9 !rule_order" {
		t.Errorf("with Suppression off: %s", got)
	}
	r.store = nil
	if got := at("203.0.113.200"); got != "unknown unknown: ip unknown > " {
		t.Errorf("without sets: %s", got)
	}
	if got := simulate(r.lister, t, `{"target": "a.example"}`).short(); got != "dns unknown because=access; ip unknown > " {
		t.Errorf("without pfB-DNS: %s", got)
	}
}

// Scenario (#4300): what stops a query besides a list has its own code and its own change, and a change that Core cannot name has none.
func TestSimulateTrafficDiagnosesTheOtherAnswers(t *testing.T) {
	ends := func(s dns.Segment, a dns.Answer, before ...dns.Segment) dns.Trace {
		s.ID, s.Details = dns.SegmentAnswer, a
		return dns.Trace{Name: "a.example", Type: "AAAA", Segments: append(before, s)}
	}
	lock := dns.Segment{ID: dns.SegmentLayers, Status: dns.Blocked, Details: []decider.LayerTrace{{Decided: decider.Decided{Policy: "p", Action: "block"}, NameTrace: decider.NameTrace{Blocked: true, Temporary: "lock"}}}}
	aliasLock := dns.Segment{ID: dns.SegmentCNAME, Status: dns.Blocked, Details: []decider.AliasTrace{{Policy: "p", Name: "b.example", NameTrace: decider.NameTrace{Blocked: true, Temporary: "lock"}}}}
	blocked := dns.Segment{Status: dns.Blocked, Code: "blocked"}
	for _, c := range []struct {
		trace dns.Trace
		want  string
	}{
		{ends(dns.Segment{Status: dns.Blocked, Code: "refused"}, dns.Answer{Rcode: "REFUSED"}), "dns refused > dns allow_client client=192.0.2.1"},
		{ends(dns.Segment{Status: dns.Blocked, Code: "no_reply"}, dns.Answer{}), "dns no_reply > dns allow_client client=192.0.2.1"},
		{ends(blocked, dns.Answer{Action: "noaaaa", Policy: "p", Rule: ".example"}), "dns no_aaaa policy=p rule=.example > dns turn_off feature=noAaaa policy=p"},
		{ends(blocked, dns.Answer{Action: "block", Policy: "p", Rule: "a.example"}, lock), "dns blocked policy=p rule=a.example > dns end_lock domain=a.example"},
		{ends(blocked, dns.Answer{Action: "block", Policy: "p", Rule: "b.example"}, aliasLock), "dns cname_blocked name=b.example policy=p rule=b.example > dns end_lock domain=b.example"},
	} {
		found, solutions := diagnose(&c.trace, simulatedInput{Client: "192.0.2.1"}, dns.Segment{ID: segmentIPLists, Status: dns.Skipped, Code: "no_address"}, nil, true)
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
