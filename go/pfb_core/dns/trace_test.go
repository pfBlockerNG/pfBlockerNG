package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

const (
	tracedKid    = "192.0.2.10" // p.kid applies to it
	tracedOther  = "192.0.2.11" // Baseline alone
	tracedBypass = "192.0.2.12" // p.all, which bypasses all
	tracedListed = "192.0.2.13" // on the bypass list
	tracedMAC    = "192.0.2.14" // may be a User known by a MAC address
)

// traceRig is a Gateway that serves the real decider, in front of an Unbound that answers from cnames.
type traceRig struct {
	t      *testing.T
	g      *Gateway
	up     *fakeUpstream
	path   string
	set    dnsbl.Set
	dns    map[string]any
	policy map[string]any
	layers []decider.Layer
	config *Config
	logs   *capture
	cnames map[string]string // every other name is 203.0.113.9
	rows   func(line string, columns []string)
}

func newTraceRig(t *testing.T, edit func(*traceRig)) *traceRig {
	t.Helper()
	r := &traceRig{t: t, path: filepath.Join(t.TempDir(), "dnsbl.snapshot"), cnames: map[string]string{
		"shop.example": "cdn.example", "cdn.example": "tracker.example", "alias.example": "cdn.example.net", "idn.example": "xn--pple-43d.example", "loop.example": "pool.example", "pool.example": "loop.example"}}
	for i := range maxChain + 1 {
		r.cnames[fmt.Sprintf("c%d.example", i)] = fmt.Sprintf("c%d.example", i+1)
	}
	r.up = newFakeUpstream(t, answering(func(q seenQuery) [][]byte { return r.unbound(q.wire) }))
	r.dns, r.policy = coretest.Settings()
	r.dns["cnameValidation"], r.dns["groupPolicy"], r.dns["groupPolicyBypassList"] = true, true, []any{map[string]any{"cidr": tracedListed}}
	r.dns["idnMode"], r.dns["idnBlockMalicious"], r.dns["control"] = "confusable", false, true
	r.set = dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "Base", Group: "DNSBL_Base", LogFlag: "1", Rows: []string{"ads.example", "tracker.example", "spared.example"}}, {Name: "Permits", Group: "DNSBL_Permits", LogFlag: "1", Provenance: "user", Mode: "permit", Rows: []string{"spared.example"}},
		{Name: "V4", Group: "DNSBL_V4", LogFlag: "1", Provenance: "user", Mode: dnsbl.NoAAAA, Rows: []string{"v4.example"}}},
		SafeSearch: []dnsbl.SafeSearch{{Host: "search.example", A: "192.0.2.80", List: "safesearch"}, {Host: "video.example", A: "cname", AAAA: "strict.example", List: "youtube"}}}
	r.layers = []decider.Layer{{ID: "p.kid", DNS: r.dns, Policy: r.policy, Set: dnsbl.Set{BuiltinLogFlag: "1",
		Feeds: []dnsbl.Feed{{Name: "Own", Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Rows: []string{"games.example"}},
			{Name: "Permits", Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Mode: "permit", Rows: []string{"ads.example"}}}}}, {ID: "p.all", Bypass: true}}
	r.config = &Config{Listen: []string{"127.0.0.1"}, Unbound: r.up.addr, DNSName: "fw.example", DDR: true, NameAnswers: []string{"127.0.0.1=192.0.2.53"}}
	if edit != nil {
		edit(r)
	}
	if r.path != "" {
		if _, err := decider.WriteSnapshot(r.path, r.set, r.dns, r.policy, decider.Policies{Clients: []byte("{}"), Layers: r.layers}); err != nil {
			t.Fatal(err)
		}
	}
	r.logs = &capture{}
	r.g = newGatewayWith(Paths{LogDir: t.TempDir(), StatsDir: t.TempDir()}, func() decider.Options {
		return decider.Options{Snapshot: r.path, DNS: r.dns, Policy: r.policy, RowsOnly: true, Rows: r.rows,
			PoliciesOf: func(text []byte, a netip.Addr) []string { return r.clients(text, a).Policies }}
	}, func() (map[string]any, map[string]any) { return r.dns, r.policy }, nil, &heldBinder{wants: func() []dnslisten.Want { return []dnslisten.Want{{Kind: "udp+tcp", Host: "127.0.0.1"}} }}, nil, r.logs.logf, seams{})
	t.Cleanup(r.g.Stop)
	r.g.SetACL(aclRows(t, "access-control: 192.0.2.0/24 allow\naccess-control: 198.51.100.1/32 deny\naccess-control: 198.51.100.2/32 refuse"))
	r.g.SetLocal(local.New([]local.Record{{Name: "nas.example", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.77")}}}))
	r.g.Apply(r.config)
	within(t, "serving", r.g.Serving)
	return r
}

// clients is who the clients of these tests are.
func (r *traceRig) clients(_ []byte, a netip.Addr) clientpolicy.Explanation {
	e := clientpolicy.Explanation{MACUnknown: a.String() == tracedMAC}
	e.Policies = append(map[string][]string{tracedKid: {"p.kid"}, tracedBypass: {"p.all"}}[a.String()], clientpolicy.Baseline)
	return e
}

func (r *traceRig) unbound(wire []byte) [][]byte {
	var m dnsmessage.Message
	if err := m.Unpack(wire); err != nil {
		return nil
	}
	m.Response, m.RecursionAvailable = true, true
	q := m.Questions[0]
	name := plainName(q.Name.String())
	switch name {
	case "silent.example":
		return nil
	case "broken.example":
		m.RCode = dnsmessage.RCodeServerFailure
	case "gone.example":
		m.RCode = dnsmessage.RCodeNameError
	default:
		head := func(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
			return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET, TTL: 60}
		}
		for seen := 0; r.cnames[name] != "" && seen < len(r.cnames); seen++ {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: head(name, dnsmessage.TypeCNAME),
				Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(r.cnames[name] + ".")}})
			name = r.cnames[name]
		}
		if (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL && name != "minimal.example") && r.cnames[name] == "" {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: head(name, dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}}})
		}
	}
	out, err := m.Pack()
	if name == "garbled.example" {
		out = out[:len(out)-2] // the address is cut short
	}
	if err != nil {
		r.t.Error(err)
	}
	return [][]byte{out}
}

func (r *traceRig) trace(q TraceQuery) Trace {
	r.t.Helper()
	if q.Clients == nil {
		q.Clients = r.clients
	}
	tr, err := r.g.Trace(r.t.Context(), q)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := json.Marshal(tr); err != nil {
		r.t.Error(err)
	}
	return tr
}

// live is what a client gets for the same question on the way its queries take.
func (r *traceRig) live(q TraceQuery) Answer {
	r.t.Helper()
	g := r.g.srv.g
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 9, RecursionDesired: true}, Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName(q.Name + "."), Type: dnsmessage.Type(max(q.Type, 1)), Class: dnsmessage.ClassINET}}}
	wire, err := msg.Pack()
	if err != nil {
		r.t.Fatal(err)
	}
	plain := q.Transport == ""
	disp, reply := g.screen(q.Client, q.Listener, q.Listener, transportOf(plain, false), wire)
	if disp == toDecider {
		src, dst := netip.AddrPortFrom(q.Client, 53), ap("192.0.2.1:53")
		reply = g.resolve(r.t.Context(), q.Client, q.Listener, clientTCP, wire, g.via(func(ctx context.Context, w []byte) []byte { return g.up.exchangeUDPThenTCP(ctx, src, dst, w) }))
	}
	return answerOf(reply)
}

// steps is a trace in short, without the segments whose code is in leave.
func steps(tr Trace, leave ...string) string {
	var out []string
	for _, s := range tr.Segments {
		if slices.Contains(leave, s.Code) {
			continue
		}
		text := s.ID + " " + string(s.Status) + " " + s.Code
		for _, k := range slices.Sorted(maps.Keys(s.Params)) {
			text += " " + k + "=" + s.Params[k]
		}
		out = append(out, text)
	}
	return strings.Join(out, "; ")
}

func lastAnswer(tr Trace) Answer { return tr.Segments[len(tr.Segments)-1].Details.(Answer) }

func detailsOf[T any](t *testing.T, tr Trace, id string) T {
	t.Helper()
	for _, s := range tr.Segments {
		if s.ID == id {
			if d, ok := s.Details.(T); ok {
				return d
			}
		}
	}
	t.Fatalf("no %s with its details in %s", id, steps(tr))
	panic("unreachable")
}

// Scenario (#4299): a trace names each step a query takes and how it ended, and its last step is what the same client gets.
func TestATraceNamesEachStepAndEndsInTheLiveAnswer(t *testing.T) {
	r := newTraceRig(t, nil)
	const base = "policy=" + clientpolicy.Baseline
	from := func(route string) string { return "resolution pass answered rcode=NOERROR route=" + route }
	for _, c := range []struct {
		client, name string
		qtype        dnsmessage.Type
		transport    string
		want         string // without what passes with nothing to say
	}{
		{"198.51.100.1", "ads.example", 0, "", "access blocked denied; answer blocked no_reply"},
		{"198.51.100.2", "ads.example", 0, "", "access blocked refused; answer blocked refused"},
		{"203.0.113.1", "ads.example", 0, "", "access blocked refused; answer blocked refused"},
		{tracedOther, "fw.example", 0, "", "own_answer pass answered by=dns_name; answer pass answered"},
		{tracedOther, "fw.example", dnsmessage.TypeAAAA, "", "own_answer pass answered by=dns_name; answer pass nodata"},
		{tracedOther, "_dns.resolver.arpa", dnsmessage.TypeSVCB, "", "own_answer pass answered by=ddr; answer pass nodata"},
		{tracedOther, "nas.example", 0, "", "own_answer pass answered by=local_record; answer pass answered"},
		{tracedOther, "ads.example", 0, "", "layers blocked block " + base + " rule=ads.example; answer blocked blocked"},
		{tracedOther, "ads.example", 0, "DoT", "layers blocked block " + base + " rule=ads.example; answer blocked blocked"},
		{tracedOther, "v4.example", dnsmessage.TypeAAAA, "", "layers blocked noaaaa " + base + " rule=v4.example; answer blocked blocked"},
		{tracedOther, "search.example", 0, "", "layers pass safesearch " + base + " rule=search.example; answer pass redirected"},
		{tracedOther, "video.example", 0, "", "layers pass safesearch " + base + " rule=video.example; " + from("unbound") + "; cname pass no_match; answer pass redirected"},
		{tracedOther, "free.example", 0, "", from("unbound") + "; answer pass answered"},
		{tracedOther, "free.example", dnsmessage.TypeMX, "", from("unbound") + "; answer pass nodata"},
		{tracedOther, "gone.example", 0, "", "resolution pass answered rcode=NXDOMAIN route=unbound; answer pass nxdomain"},
		{tracedOther, "broken.example", 0, "", "resolution error rcode rcode=SERVFAIL route=unbound; answer error rcode rcode=SERVFAIL"},
		{tracedOther, "alias.example", dnsmessage.TypeAAAA, "", from("unbound") + "; cname skipped not_judged; answer pass nodata"}, // one record is not judged
		{tracedOther, "alias.example", dnsmessage.TypeCNAME, "", from("unbound") + "; cname skipped not_judged; answer pass answered"},
		{tracedOther, "search.example", dnsmessage.TypeAAAA, "", "layers pass safesearch " + base + " rule=search.example; answer pass nodata"},
		{tracedOther, "spared.example", 0, "", "layers pass listed feed=Base match=spared.example permit=spared.example " + base + " rule=spared.example; " + from("unbound") + "; answer pass answered"},
		{tracedOther, "xn--pple-43d.example", 0, "", "layers alert idn_alert; " + from("unbound") + "; answer pass answered"},
		{tracedOther, "idn.example", 0, "", from("unbound") + "; cname alert idn_alert; answer pass answered"},
		{tracedKid, "ads.example", 0, "", "layers pass permit policy=p.kid rule=ads.example; " + from("unbound") + "; answer pass answered"},
		{tracedKid, "games.example", 0, "", "layers blocked block policy=p.kid rule=games.example; answer blocked blocked"},
		{tracedOther, "shop.example", 0, "", from("unbound") + "; cname blocked block " + base + " rule=tracker.example; answer blocked blocked"},
		{tracedOther, "alias.example", 0, "", from("unbound") + "; cname pass no_match; answer pass answered"},
		{tracedBypass, "ads.example", 0, "", "layers pass bypass policy=p.all; " + from("unbound") + "; answer pass answered"},
		{tracedBypass, "shop.example", 0, "", "layers pass bypass policy=p.all; " + from("unbound") + "; cname skipped decided_before; answer pass answered"},
		{tracedListed, "ads.example", 0, "", "clients pass bypassed by=list; layers skipped bypassed; " + from("unbound") + "; answer pass answered"},
	} {
		q := TraceQuery{Name: c.name, Type: uint16(c.qtype), Client: netip.MustParseAddr(c.client), Transport: c.transport, Listener: netip.MustParseAddr("127.0.0.1")}
		tr := r.trace(q)
		got := steps(tr, "allowed", "none", "policies", "not_needed", "no_cname", "not_resolved")
		if got = strings.Replace(got, "layers pass no_match; ", "", 1); got != c.want {
			t.Errorf("%s asks %s %s %s:\n got %s\nwant %s", c.client, c.name, tr.Type, c.transport, got, c.want)
		}
		a, live := lastAnswer(tr), r.live(q)
		if a.Rcode != live.Rcode || !reflect.DeepEqual(a.Records, live.Records) || !reflect.DeepEqual(a.Addresses, live.Addresses) {
			t.Errorf("%s asks %s %s: the trace ends in %+v, the client gets %+v", c.client, c.name, tr.Type, a, live)
		}
	}
}

// A layer that is not the last one can decide: those after it are weaker (issue #6096).
func TestATraceNamesTheLayerThatDecidesBeforeOthers(t *testing.T) {
	r := newTraceRig(t, func(r *traceRig) {
		r.layers[0].Set.Feeds = []dnsbl.Feed{{Name: "Kids", Group: "DNSBL_Kids", LogFlag: "1", Rows: []string{"toys.example"}}}
	})
	tr := r.trace(TraceQuery{Name: "toys.example", Client: netip.MustParseAddr(tracedKid)})
	if got, want := steps(tr, "allowed", "none", "policies", "not_needed", "no_cname", "not_resolved"), "layers blocked block policy=p.kid rule=toys.example; answer blocked blocked"; got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
	if layers := detailsOf[[]decider.LayerTrace](t, tr, SegmentLayers); len(layers) != 2 {
		t.Errorf("the layers are %+v", layers)
	}
}

// What permits the name asked covers its CNAME targets, so it is the rule by which a listed one passes.
func TestATraceNamesWhatCoversAListedCNAMETarget(t *testing.T) {
	r := newTraceRig(t, func(r *traceRig) {
		r.layers[0].Set.Feeds = []dnsbl.Feed{{Name: "Kids", Group: "DNSBL_Kids", LogFlag: "1", Rows: []string{"tracker.example"}}}
		r.set.Feeds = append(r.set.Feeds, dnsbl.Feed{Name: "Shop", Group: "DNSBL_Permits", LogFlag: "1", Provenance: "user", Mode: "permit", Rows: []string{"shop.example"}})
	})
	got := steps(r.trace(TraceQuery{Name: "shop.example", Client: netip.MustParseAddr(tracedKid)}))
	if want := "cname pass listed feed=Kids match=tracker.example permit=shop.example policy=p.kid rule=shop.example"; !strings.Contains(got, want) {
		t.Errorf("got %s, want %s in it", got, want)
	}
}

// Scenario (#4299): the steps say what they saw: the policies, the layers, the servers asked, the chain of CNAMEs, and what decided the answer.
func TestATraceGivesTheDetailsOfItsSteps(t *testing.T) {
	r := newTraceRig(t, nil)
	tr := r.trace(TraceQuery{Name: "Shop.Example.", Client: netip.MustParseAddr(tracedKid)})
	if tr.Name != "shop.example" || tr.Type != "A" {
		t.Errorf("the trace is of %s %s", tr.Name, tr.Type)
	}
	if got := detailsOf[TracedClient](t, tr, SegmentClients).Policies; !slices.Equal(got, []string{"p.kid", clientpolicy.Baseline}) {
		t.Errorf("the policies are %v", got)
	}
	layers := detailsOf[[]decider.LayerTrace](t, tr, SegmentLayers)
	if len(layers) != 2 || layers[0].Policy != "p.kid" || layers[1].Policy != clientpolicy.Baseline {
		t.Errorf("the layers are %+v", layers)
	}
	res := detailsOf[Resolution](t, tr, SegmentResolution)
	if !slices.Equal(res.Chain, []string{"cdn.example", "tracker.example"}) || len(res.Exchanges) != 1 || res.Exchanges[0].Name != "shop.example" ||
		!reflect.DeepEqual(res.Exchanges[0].Servers, []forward.Asked{{Server: "unbound", Rcode: "NOERROR"}}) || len(res.Exchanges[0].Records) != 3 {
		t.Errorf("the resolution is %+v", res)
	}
	aliases := detailsOf[[]decider.AliasTrace](t, tr, SegmentCNAME)
	last := aliases[len(aliases)-1]
	if last.Policy != clientpolicy.Baseline || last.Name != "tracker.example" || !last.Blocked || *last.Match != (decider.Match{Entry: "tracker.example", Feed: "Base", Group: "DNSBL_Base"}) {
		t.Errorf("the CNAME targets are %+v", aliases)
	}
	a := lastAnswer(tr)
	if a.Policy != clientpolicy.Baseline || a.Action != "block" || a.Rule != "tracker.example" || a.Generation == 0 || len(a.Addresses) != 1 {
		t.Errorf("the answer is %+v", a)
	}

	video := detailsOf[Resolution](t, r.trace(TraceQuery{Name: "video.example"}), SegmentResolution)
	if last := video.Exchanges[len(video.Exchanges)-1]; last.Name != "strict.example" {
		t.Errorf("SafeSearch's redirect asks %+v", video)
	}
}

// Scenario (#4299): what Core cannot know is said to be unknown, by the step it is missing in and by the answer, and is never a pass.
func TestATraceSaysWhatIsUnknown(t *testing.T) {
	r := newTraceRig(t, nil)
	other := netip.MustParseAddr(tracedOther)
	for _, c := range []struct {
		q    TraceQuery
		want string
	}{
		{TraceQuery{Name: "fw.example", Client: other}, "own_answer unknown listener_needed by=dns_name; answer unknown unknown because=own_answer"},
		{TraceQuery{Name: "_dns.resolver.arpa", Type: 64, Client: other}, "own_answer unknown listener_needed by=ddr; answer unknown unknown because=own_answer"},
		{TraceQuery{Name: "_dns.resolver.arpa", Type: 64, Client: other, Transport: "DoH"}, "own_answer pass answered by=ddr; answer pass nodata"},
		{TraceQuery{Name: "ads.example", Client: netip.MustParseAddr(tracedMAC)},
			"clients unknown mac_unknown; layers blocked block policy=" + clientpolicy.Baseline + " rule=ads.example; cname skipped not_resolved; answer unknown unknown because=clients"},
		{TraceQuery{Name: "free.example", Client: other, NoUpstream: true},
			"layers pass no_match; resolution skipped resolve_off; cname skipped not_resolved; answer unknown unknown because=resolution"},
		{TraceQuery{Name: "ads.example", Client: other, NoUpstream: true},
			"layers blocked block policy=" + clientpolicy.Baseline + " rule=ads.example; cname skipped not_resolved; answer blocked blocked"},
		{TraceQuery{Name: "ads.example"}, "access skipped no_client; clients skipped no_client; layers blocked block policy=" + clientpolicy.Baseline +
			" rule=ads.example; cname skipped not_resolved; answer blocked blocked"},
	} {
		if got := steps(r.trace(c.q), "allowed", "none", "policies", "not_needed", "no_cname"); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.q, got, c.want)
		}
	}
	if got := detailsOf[TracedClient](t, r.trace(TraceQuery{Name: "ads.example"}), SegmentClients).Policies; !slices.Equal(got, []string{clientpolicy.Baseline}) {
		t.Errorf("without a client the policies are %v", got)
	}
	if a := lastAnswer(r.trace(TraceQuery{Name: "free.example", Client: other, NoUpstream: true})); a.Rcode != "" || len(a.Addresses) != 0 {
		t.Errorf("with nothing asked, the answer is %+v", a)
	}

	r.g.Apply(nil)
	within(t, "stopped", func() bool { return !r.g.Serving() })
	if got, want := steps(r.trace(TraceQuery{Name: "ads.example"})), "access unknown not_serving state=stopped; answer unknown unknown because=access"; got != want {
		t.Errorf("not serving: %s, want %s", got, want)
	}
}

// Scenario (#4357): the trace of a name that pfB-DNS answers itself, in place of the servers it forwards to, says so.
func TestATraceOfANameThatIsNotForwardedSaysSo(t *testing.T) {
	r := newTraceRig(t, func(r *traceRig) {
		r.config.Forward = forward.Config{Servers: []forward.Server{{Transport: forward.UDP, Addr: ap(r.up.addr)}}}
		r.config.DNSName = "" // the default
	})
	q := TraceQuery{Name: "5.1.168.192.in-addr.arpa", Type: 12, Client: netip.MustParseAddr(tracedOther)}
	if got, want := steps(r.trace(q), "allowed", "none", "policies", "no_cname", "no_match"), "resolution pass local rcode=NXDOMAIN route=local; answer pass nxdomain"; got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}

	// a zone with a local record in it exists: "no such name" for it could hide the record from a client that asks through a cache
	r.g.SetLocal(local.New([]local.Record{{Name: "nas.floor.home.arpa", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.77")}}}))
	q = TraceQuery{Name: "floor.home.arpa", Client: q.Client}
	if got, want := steps(r.trace(q), "allowed", "none", "policies", "no_cname", "no_match"), "resolution pass local rcode=NOERROR route=local; answer pass nodata"; got != want {
		t.Errorf("above a local record: got %s\nwant %s", got, want)
	}

	r = newTraceRig(t, func(r *traceRig) {
		r.config.Forward = forward.Config{Servers: []forward.Server{{Transport: forward.UDP, Addr: ap(r.up.addr)}}}
		r.config.DNSName = "dns.pfb.home.arpa"
	})
	// so do the DNS Name, whose addresses alone the gateway answers, and the names above it
	const exists, not = "resolution pass local rcode=NOERROR route=local; answer pass nodata", "resolution pass local rcode=NXDOMAIN route=local; answer pass nxdomain"
	for name, c := range map[string]struct {
		qtype uint16
		want  string
	}{"DNS.pfb.home.arpa": {65, exists}, "pfb.home.arpa": {1, exists}, "fb.home.arpa": {1, not}} {
		q = TraceQuery{Name: name, Type: c.qtype, Client: q.Client}
		if got, want := steps(r.trace(q), "allowed", "none", "policies", "no_cname", "no_match"), c.want; got != want {
			t.Errorf("%s: got %s\nwant %s", name, got, want)
		}
	}
}

// Scenario (#4299): with DNSBL off its steps are skipped; with DNSBL on and no snapshot loaded they are unknown.
func TestATraceWithoutDNSBL(t *testing.T) {
	free := TraceQuery{Name: "ads.example", Client: netip.MustParseAddr(tracedOther)}
	off := newTraceRig(t, func(r *traceRig) { r.config.NoModule = true })
	if got, want := steps(off.trace(free), "allowed", "none", "no_cname"), "clients skipped dnsbl_off; layers skipped dnsbl_off; "+
		"resolution pass answered rcode=NOERROR route=unbound; answer pass answered"; got != want {
		t.Errorf("DNSBL off: %s, want %s", got, want)
	}
	alias := TraceQuery{Name: "alias.example", Client: free.Client}
	if got := steps(off.trace(alias)); !strings.Contains(got, "cname skipped dnsbl_off") {
		t.Errorf("DNSBL off, and a CNAME: %s", got)
	}
	none := newTraceRig(t, func(r *traceRig) { r.path = "" })
	got := steps(none.trace(free), "allowed", "none", "no_cname")
	if !strings.HasPrefix(got, "clients unknown no_snapshot; layers unknown no_snapshot reason=") || !strings.HasSuffix(got, "answer unknown unknown because=clients,layers") {
		t.Errorf("no snapshot: %s", got)
	}
}

// Scenario (#4986): when no snapshot that was written loads, a trace shows the SERVFAIL that the client gets.
func TestATraceWhileNoSnapshotLoads(t *testing.T) {
	path := t.TempDir() + "/dnsbl.snapshot"
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	damaged := newTraceRig(t, func(r *traceRig) { r.path = "" })
	damaged.g.Apply(nil)
	within(t, "stopped", func() bool { return !damaged.g.Serving() })
	damaged.path = path
	damaged.g.Apply(damaged.config)
	within(t, "serving again", damaged.g.Serving)
	trace := damaged.trace(TraceQuery{Name: "ads.example", Client: netip.MustParseAddr(tracedOther)})
	got := steps(trace, "allowed", "none", "no_cname")
	if !strings.HasPrefix(got, "clients skipped no_snapshot; layers error no_snapshot reason=") || !strings.HasSuffix(got, "answer error rcode rcode=SERVFAIL") {
		t.Errorf("no snapshot loads: %s, want the client's SERVFAIL", got)
	}
}

// Scenario (#4299): a trace ends whatever the servers do: a chain of CNAMEs without an end, one that is too long, a server that says
// nothing, and one that is gone.
func TestATraceIsBounded(t *testing.T) {
	r := newTraceRig(t, func(r *traceRig) { r.dns["cnameValidation"] = false })
	asks := func(name string) string {
		return steps(r.trace(TraceQuery{Name: name}), "no_client", "none", "no_match")
	}
	answered := "resolution pass answered rcode=NOERROR route=unbound; "
	for name, want := range map[string]string{
		"loop.example": answered + "cname alert loop; answer pass nodata",
		"c0.example":   answered + "cname alert too_long; answer pass answered",
		"shop.example": answered + "cname skipped validation_off; answer pass answered",
	} {
		if got := asks(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if got := asks("broken.example"); !strings.Contains(got, "cname skipped not_resolved") {
		t.Errorf("a failure is said to have no CNAME: %s", got)
	}
	if got := asks("video.example"); !strings.Contains(got, "cname skipped decided_before") {
		t.Errorf("SafeSearch's CNAME is said to be none: %s", got)
	}
	if got := steps(newTraceRig(t, nil).trace(TraceQuery{Name: "loop.example"})); !strings.Contains(got, "cname alert loop") {
		t.Errorf("with CNAME Validation on: %s", got)
	}
	r.g.srv.g.timeout, r.g.srv.g.grace = 100*time.Millisecond, 0
	if got, want := asks("silent.example"), "resolution error timeout; cname skipped not_resolved; answer error rcode rcode=SERVFAIL"; got != want {
		t.Errorf("silence: %s, want %s", got, want)
	}
	slow := TraceQuery{Name: "free.example", Client: netip.MustParseAddr(tracedListed), Clients: func(text []byte, a netip.Addr) clientpolicy.Explanation {
		time.Sleep(300 * time.Millisecond) // longer than the query has, which asks for no policies of a client on the bypass list
		return r.clients(text, a)
	}}
	if got := steps(r.trace(slow)); !strings.HasSuffix(got, "answer pass answered") {
		t.Errorf("a slow look for the client's policies: %s", got)
	}
	r.g.srv.g.timeout = watchdog
	_, _ = r.up.udp.Close(), r.up.tcp.Close()
	if got, want := asks("free.example"), "resolution error no_answer; cname skipped not_resolved; answer error rcode rcode=SERVFAIL"; got != want {
		t.Errorf("Unbound is gone: %s, want %s", got, want)
	}
}

// Scenario (#6177): the decider panics during a trace. The trace is an error, not an answer, and the next one is answered.
func TestATraceInWhichTheDeciderPanicsIsAnError(t *testing.T) {
	r := newTraceRig(t, nil)
	panicked := false
	q := TraceQuery{Name: "free.example", Client: netip.MustParseAddr(tracedKid), Clients: func(text []byte, a netip.Addr) clientpolicy.Explanation {
		if !panicked { // only in the decider: the trace asks again after it
			panicked = true
			panic("no clients")
		}
		return r.clients(text, a)
	}}
	if tr, err := r.g.Trace(t.Context(), q); err == nil || len(tr.Segments) != 0 {
		t.Errorf("the trace is %+v with error %v, want an error alone", tr, err)
	}
	if got := steps(r.trace(TraceQuery{Name: "free.example"})); !strings.HasSuffix(got, "answer pass answered") {
		t.Errorf("the trace after it: %s", got)
	}
}

// Scenario (#4299): a trace opens no pinhole and caches no reply, where a query does both.
func TestATraceOpensAndCachesNothing(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	go func() {
		buf := make([]byte, maxWire)
		for {
			n, from, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteToUDPAddrPort(replyWithAddresses(t, buf[:n], pinholeDestination), from)
		}
	}()
	r := newTraceRig(t, func(r *traceRig) {
		r.config.Forward = forward.Config{Unbound: true, CacheMax: time.Hour, CacheSize: 10, Domains: []forward.DomainRoute{{Domain: "corp.example",
			Servers: []forward.Server{{Transport: forward.UDP, Addr: server.LocalAddr().(*net.UDPAddr).AddrPort()}}}}}
	})
	g, opened := r.g.srv.g, 0
	g.pinholes = func(netip.Addr, []byte) <-chan struct{} { opened++; return nil }
	q := TraceQuery{Name: "a.corp.example", Client: netip.MustParseAddr(tracedOther)}
	tr := r.trace(q)
	if got := g.router.Load().CacheStats().Entries; opened != 0 || got != 0 || !strings.Contains(steps(tr), "route=domain:corp.example") {
		t.Errorf("the trace %s opened %d pinholes and cached %d replies", steps(tr), opened, got)
	}
	r.live(q)
	if got := g.router.Load().CacheStats().Entries; opened != 1 || got != 1 {
		t.Errorf("a query opened %d pinholes and cached %d replies, so this test shows nothing", opened, got)
	}
}

// Scenario (#4300): a trace has the addresses that a client would get for a name if DNSBL did not hide them, which changes no step and not the answer; it
// asks nothing with NoUpstream.
func TestATraceGivesTheAddressesOfABlockedName(t *testing.T) {
	r := newTraceRig(t, func(r *traceRig) {
		r.set.SafeSearch = append(r.set.SafeSearch, dnsbl.SafeSearch{Host: "doh.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"},
			dnsbl.SafeSearch{Host: "lost.example", A: "cname", AAAA: "gone.example", List: "youtube"}, dnsbl.SafeSearch{Host: "down.example", A: "cname", AAAA: "broken.example", List: "youtube"})
		r.set.Feeds[0].Rows = append(r.set.Feeds[0].Rows, "broken.example", "garbled.example", "both.example", "minimal.example")
	})
	real := []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	for _, c := range []struct {
		q    TraceQuery
		want *Withheld
	}{
		{TraceQuery{Name: "ads.example"}, &Withheld{true, real}},
		{TraceQuery{Name: "ads.example", NoUpstream: true}, &Withheld{}},
		{TraceQuery{Name: "doh.example"}, &Withheld{true, real}},
		{TraceQuery{Name: "shop.example"}, &Withheld{true, real}}, // blocked by its CNAME target, so already resolved
		{TraceQuery{Name: "free.example"}, nil},
		{TraceQuery{Name: "search.example"}, nil},
		{TraceQuery{Name: "lost.example"}, &Withheld{true, real}}, // sent to a name that does not exist
		{TraceQuery{Name: "down.example"}, nil},                   // sent to a name that fails
		{TraceQuery{Name: "broken.example"}, &Withheld{}},         // its lookup fails
		{TraceQuery{Name: "garbled.example"}, &Withheld{}},        // its answer does not read
		{TraceQuery{Name: "both.example", Type: 255}, &Withheld{true, real}},
		{TraceQuery{Name: "shop.example", Type: 255, Client: netip.MustParseAddr(tracedKid)}, &Withheld{true, real}},
		{TraceQuery{Name: "minimal.example", Type: 255}, &Withheld{}},          // RFC 8482: a server need not say all to ANY
		{TraceQuery{Name: "ads.example", Type: 16}, &Withheld{Known: true}},    // a TXT record has no address
		{TraceQuery{Name: "search.example", Type: 28}, &Withheld{Known: true}}, // the redirect has no IPv6
		{TraceQuery{Name: "v4.example", Type: 28}, &Withheld{Known: true}},
	} {
		got := r.trace(c.q)
		if !reflect.DeepEqual(got.Withheld, c.want) {
			t.Errorf("%+v: %+v, want %+v", c.q, got.Withheld, c.want)
		}
		if res := steps(got); c.q.Name == "ads.example" && !strings.Contains(res, "resolution skipped not_needed") {
			t.Errorf("the steps are %s", res)
		}
	}
	for len(r.up.queries) > 0 {
		<-r.up.queries
	}
	if r.trace(TraceQuery{Name: "shop.example"}); len(r.up.queries) != 1 {
		t.Errorf("a name blocked by its CNAME target was asked %d times, want 1", len(r.up.queries))
	}
	<-r.up.queries
	if r.trace(TraceQuery{Name: "ads.example", Type: 16}); len(r.up.queries) != 0 {
		t.Errorf("a blocked name was asked %d times for a type that has no address, want 0", len(r.up.queries))
	}
	layers := detailsOf[[]decider.LayerTrace](t, r.trace(TraceQuery{Name: "doh.example"}), SegmentLayers)
	if last := layers[len(layers)-1]; last.Feature != "safeSearchDoh" {
		t.Errorf("the layer that hides doh.example: %+v", last)
	}
}

func TestATraceRefusesWhatIsNoQuery(t *testing.T) {
	g := newApplyRig(t).g
	for _, q := range []TraceQuery{{}, {Name: "a..example"}, {Name: "a b.example"}, {Name: "bücher.example"}, {Name: strings.Repeat("a", 64) + ".example"},
		{Name: strings.Repeat("a.", 200)}, {Name: "a.example", Transport: "carrier pigeon"}} {
		if _, err := g.Trace(t.Context(), q); err == nil {
			t.Errorf("%+v is traced", q)
		}
	}
	if _, err := g.Trace(t.Context(), TraceQuery{Name: "."}); err != nil {
		t.Errorf("the root: %v", err)
	}
}

// Scenario (#4299): the deprecated DNS-TXT control command is not run, and the trace does not say that it knows the answer.
func TestATraceOfAControlCommandIsUnknown(t *testing.T) {
	r := newTraceRig(t, func(r *traceRig) { r.dns["controlLegacy"] = true })
	r.g.SetACL(aclRows(t, "access-control: 127.0.0.1/32 allow"))
	tr := r.trace(TraceQuery{Name: "python_control.disable", Type: uint16(dnsmessage.TypeTXT), Client: netip.MustParseAddr("127.0.0.1")})
	if a := lastAnswer(tr); a.Rcode != "" || a.Records != nil {
		t.Errorf("the answer that no client gets is %+v", a)
	}
	if after := steps(r.trace(TraceQuery{Name: "ads.example"})); !strings.HasSuffix(after, "answer blocked blocked") {
		t.Errorf("after it, %s", after)
	}
	got := steps(tr)
	if !strings.Contains(got, "layers unknown control_command") || !strings.HasSuffix(got, "answer unknown unknown because=layers") {
		t.Error(got)
	}
}

// Scenario (#4299): pfB-DNS stops while a trace waits for Unbound. The trace ends with it and does not hold the stop up.
func TestAStopEndsATrace(t *testing.T) {
	r := newTraceRig(t, nil)
	done := make(chan error, 2)
	traced := func(ctx context.Context) {
		go func() {
			_, err := r.g.Trace(ctx, TraceQuery{Name: "silent.example"})
			done <- err
		}()
		r.up.next()
	}
	ctx, cancel := context.WithCancel(t.Context())
	traced(ctx)
	cancel()
	if err := <-done; err == nil {
		t.Error("a trace that its caller ended says that the client gets SERVFAIL")
	}
	traced(t.Context())
	r.g.Stop()
	if err := <-done; err == nil {
		t.Error("a trace that the stop ended says that the client gets SERVFAIL")
	}
	if strings.Contains(r.logs.text(), "still running") {
		t.Errorf("the stop waited for the trace: %s", r.logs.text())
	}
}

// Scenario (#4299): DNSBL Control switched blocking off. The trace says so, and not that no list holds the name: Baseline's
// are not asked.
func TestATraceWhileBlockingIsOff(t *testing.T) {
	r := newTraceRig(t, nil)
	if ok, _, text, err := r.g.Control("disable"); !ok || err != nil {
		t.Fatal(text, err)
	}
	got := steps(r.trace(TraceQuery{Name: "ads.example", Client: netip.MustParseAddr(tracedOther)}), "allowed", "none", "no_cname")
	if want := "clients pass blocking_off; layers skipped blocking_off; resolution pass answered rcode=NOERROR route=unbound; answer pass answered"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// Scenario (#4299): Unbound is asked as the client, whose view it may answer by, and as 127.0.0.1 without one.
func TestATraceAsksUnboundAsTheClient(t *testing.T) {
	r := newTraceRig(t, nil)
	for client, want := range map[netip.Addr]string{netip.MustParseAddr(tracedOther): tracedOther, netip.MustParseAddr("::ffff:" + tracedKid): tracedKid, {}: "127.0.0.1"} {
		r.trace(TraceQuery{Name: "free.example", Client: client})
		if got, _ := netip.AddrFromSlice(r.up.next().header[16:20]); got.String() != want {
			t.Errorf("for %s, Unbound is asked as %s, want %s", client, got, want)
		}
	}
}
