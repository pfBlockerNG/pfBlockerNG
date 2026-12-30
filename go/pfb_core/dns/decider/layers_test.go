package decider

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// The clients of these tests: the policies that apply to each are what layered is given.
const (
	kid    = "192.0.2.10"
	parent = "192.0.2.11"
	other  = "192.0.2.12" // no policy applies to it
)

// layered is what a decider is opened with: Baseline, the policies, and who they apply to.
type layered struct {
	set         dnsbl.Set
	dns, policy map[string]any
	layers      []Layer
	of          map[string][]string // each client's policies, in order
	path        string
	rows        []string
	rowsMu      sync.Mutex
}

// listOf is a settings list of one key.
func listOf(key string, values ...string) []any {
	out := []any{}
	for _, v := range values {
		out = append(out, map[string]any{key: v})
	}
	return out
}

func feedOf(name string, rows ...string) dnsbl.Feed {
	return dnsbl.Feed{Name: name, Group: "DNSBL_" + name, LogFlag: "1", Rows: rows}
}

// baseline is a Baseline with feed rows and nothing else on; DNS Reply logging is on, so that a reply's row is written.
func baseline(rows ...string) *layered {
	b := &layered{set: dnsbl.Set{BuiltinLogFlag: "1", PSL: smallSet().PSL, Feeds: []dnsbl.Feed{feedOf("Base", rows...)}}}
	b.dns, b.policy = coretest.Settings()
	b.dns["replyLogging"] = true
	return b
}

// with adds a policy that applies to client after those it already has.
func (b *layered) with(client string, l Layer) *layered {
	b.layers = append(b.layers, l)
	if b.of == nil {
		b.of = map[string][]string{}
	}
	b.of[client] = append(b.of[client], l.ID)
	return b
}

func (b *layered) write(t *testing.T) {
	t.Helper()
	if b.path == "" {
		b.path = filepath.Join(t.TempDir(), "dnsbl.snapshot")
	}
	if _, err := WriteSnapshot(b.path, b.set, b.dns, b.policy, Policies{Clients: []byte("{}"), Layers: b.layers}); err != nil {
		t.Fatal(err)
	}
}

func (b *layered) open(t *testing.T) *Frontend {
	t.Helper()
	b.write(t)
	return openOK(t, Options{LogDir: testLogDir, StatsDir: t.TempDir(), Snapshot: b.path, DNS: b.dns, Policy: b.policy, RowsOnly: true,
		Rows: func(_ string, columns []string) {
			b.rowsMu.Lock()
			defer b.rowsMu.Unlock()
			b.rows = append(b.rows, strings.Join(slices.Delete(slices.Clone(columns), 1, 2), ",")) // without the time
		},
		PoliciesOf: func(_ []byte, client netip.Addr) []string { return b.of[client.String()] }})
}

// layer is a policy over feed rows of its own group; edit changes the settings it is built from.
func layer(id string, rows []string, edit func(l *Layer)) Layer {
	l := layerOf(id, rows, nil)
	if edit != nil {
		edit(&l)
	}
	return l
}

// own adds a Custom Source to the layer's groups, as a policy has rules of the user (issue #6162).
func (l *Layer) own(name, content, mode string, rows ...string) {
	f := contentOf(content, mode, "3", rows...)
	f.Name = name
	l.Set.Feeds = append(l.Set.Feeds, f)
}

// permits has Baseline permit the names by a Custom Source, as Layer.permits has a policy.
func (b *layered) permits(names ...string) {
	b.set.Feeds = append(b.set.Feeds, permitsOf(names...))
}

func permitsOf(names ...string) dnsbl.Feed {
	f := contentOf("", "permit", "1", names...)
	f.Name = "Permits"
	return f
}

func (l *Layer) permits(names ...string) { l.own("Permits", "", "permit", names...) }

// noAAAA has the layer's own source give no IPv6 address for the names (issue #6168).
func (l *Layer) noAAAA(names ...string) { l.own("NoAAAA", "", dnsbl.NoAAAA, names...) }

func (b *layered) noAAAA(names ...string) {
	var l Layer
	l.noAAAA(names...)
	b.set.Feeds = append(b.set.Feeds, l.Set.Feeds...)
}

func (l *Layer) denies(names ...string) { l.own("Denies", "", "", names...) }

// asks is what a client gets for a name: "block", "nodata", "nxdomain", or the addresses and aliases of the answer.
func asks(t *testing.T, f *Frontend, client, name string, qtype uint16) string {
	t.Helper()
	wire, err := dnswire.Encode(&dnswire.Message{ID: 7, Flags: dnswire.RD, Questions: []dnswire.Question{{Name: name + ".", Qtype: qtype, Qclass: dnswire.CLASS_IN}}})
	if err != nil {
		t.Fatal(err)
	}
	reply := parse(t, f.Resolve(wire, client, upstream(t), "UDP", "192.0.2.1", "em0"))
	if reply.Rcode() != RCODE_NOERROR {
		return map[int]string{RCODE_NXDOMAIN: "nxdomain"}[reply.Rcode()] + map[bool]string{true: fmt.Sprint("rcode ", reply.Rcode())}[reply.Rcode() != RCODE_NXDOMAIN]
	}
	var got []string
	for _, rr := range reply.Answers {
		switch rr.Rtype {
		case dnswire.TYPE_CNAME:
			target, _ := dnswire.NameFromRdata(rr.Rdata)
			got = append(got, strings.TrimSuffix(target, "."))
		default:
			addr, _ := netip.AddrFromSlice(rr.Rdata)
			got = append(got, addr.String())
		}
	}
	switch text := strings.Join(got, " "); text {
	case "":
		return "nodata"
	case "0.0.0.0", "::":
		return "block"
	default:
		return text
	}
}

// aliases are the names that upstream answers with a CNAME; every other one has the address real, or real6.
var aliases = map[string]string{"shop.example": "tracker.example", "news.example": "tracker.example", "python_control.example": "tracker.example",
	"chain.example": "first.example", "first.example": "second.example", "banner.example": "cdn.wild.example", "photo.example": "cdn.wild.example"}

const real, real6 = "203.0.113.9", "2001:db8::9"

func upstream(t *testing.T) forward {
	return func(wire []byte) []byte {
		query, err := dnswire.Parse(wire)
		if err != nil {
			t.Error(err)
			return nil
		}
		q := query.Questions[0]
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		var answers []dnswire.RR
		for target := aliases[name]; target != ""; target = aliases[name] {
			answers, name = append(answers, opRR(t, name+". 300 IN CNAME "+target+".")), target
		}
		switch q.Qtype {
		case RR_TYPE_A:
			answers = append(answers, opRR(t, name+". 300 IN A "+real))
		case RR_TYPE_AAAA:
			answers = append(answers, opRR(t, name+". 300 IN AAAA "+real6))
		}
		return replyTo(t, wire, 0, answers...)
	}
}

// search is a SafeSearch table with a row of each kind.
var search = []dnsbl.SafeSearch{
	{Host: "search.example", A: "192.0.2.80", AAAA: "2001:db8::80", List: "safesearch"},
	{Host: "redirect.example", A: "cname", AAAA: "strict.example", List: "safesearch"},
	{Host: "video.example", A: "192.0.2.81", List: "youtube"},
	{Host: "doh.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"},
}

const (
	safe     = "192.0.2.80"
	redirect = "strict.example " + real
)

// Issue #1617: the order within one layer is No-AAAA, a block that stands, SafeSearch, a Permit; it is the same in a policy and in
// Baseline, and nothing of a layer depends on the order of its parts.
//
// GIVEN one layer that holds a rule of each kind for the same name, WHEN a client asks, THEN the highest one answers.
func TestTheOrderWithinALayer(t *testing.T) {
	edit := func(dns, policy map[string]any, set *dnsbl.Set) {
		set.SafeSearch = search
		set.Feeds = append(set.Feeds, permitsOf("both.example", "search.example", "redirect.example", "v4.example", "doh.example"), dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Rows: []string{"mine.example", "both.example"}},
			dnsbl.Feed{Name: "NoAAAA", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Mode: dnsbl.NoAAAA, Rows: []string{"v4.example", "v4ads.example"}})
	}
	rows := []string{"ads.example", "both.example", "video.example", "v4ads.example", "@@||fine.example^", "||fine.example^", "||must.example^$important", "@@||must.example^"}
	inBaseline := baseline(rows...)
	edit(inBaseline.dns, inBaseline.policy, &inBaseline.set)
	inPolicy := baseline().with(kid, layer("p.kid", rows, func(l *Layer) { edit(l.DNS, l.Policy, &l.Set); l.Set.BuiltinLogFlag = "1" }))
	for where, b := range map[string]*layered{"Baseline": inBaseline, "a policy": inPolicy} {
		f := b.open(t)
		for _, c := range []struct {
			name  string
			qtype uint16
			want  string
		}{
			{"ads.example", RR_TYPE_A, "block"},
			{"ads.example", RR_TYPE_TXT, "nodata"},
			{"both.example", RR_TYPE_A, real},    // a Permit beats a feed and a user's block
			{"mine.example", RR_TYPE_A, "block"}, // a user's block
			{"fine.example", RR_TYPE_A, real},    // a feed's exception beats its ordinary rule
			{"must.example", RR_TYPE_A, "block"}, // but not an important one
			{"search.example", RR_TYPE_A, safe},  // SafeSearch beats a Permit
			{"redirect.example", RR_TYPE_A, redirect},
			{"doh.example", RR_TYPE_A, "nxdomain"},
			{"video.example", RR_TYPE_A, "block"},  // and a block beats SafeSearch
			{"v4.example", RR_TYPE_AAAA, "nodata"}, // No-AAAA beats a Permit
			{"v4.example", RR_TYPE_A, real},
			{"v4ads.example", RR_TYPE_AAAA, "nodata"}, // and a block
			{"v4ads.example", RR_TYPE_A, "block"},
			{"free.example", RR_TYPE_AAAA, real6},
		} {
			for _, cache := range []string{"", " again"} {
				if got := asks(t, f, kid, c.name, c.qtype); got != c.want {
					t.Errorf("%s: %s type %d%s: %s, want %s", where, c.name, c.qtype, cache, got, c.want)
				}
			}
		}
		if got := asks(t, f, other, "ads.example", RR_TYPE_A); (got == "block") != (where == "Baseline") {
			t.Errorf("%s: a client without policies gets %s", where, got)
		}
	}
}

// Of rules of one strength the first layer's decides, Baseline last; a stronger one of a later layer beats it (issue #6096).
func TestTheFirstOfEqualRulesDecides(t *testing.T) {
	b := baseline("ads.example", "games.example", "shared.example", "video.example")
	b.set.SafeSearch = search
	b.permits("denied.example")
	b.noAAAA("v4.example")
	b.with(kid, layer("p.first", []string{"shared.example"}, func(l *Layer) {
		l.permits("games.example", "search.example", "redirect.example", "v4.example", ".sub.example")
		l.denies("denied.example", ".sub.example", "later.example")
		l.own("Patterns", "regex", "permit", `000001 ^ads\.example$`)
	}))
	b.with(kid, layer("p.second", []string{"second.example", "later.example"}, func(l *Layer) { l.permits("shared.example", "later.example") }))
	f := b.open(t)
	for _, c := range []struct {
		name  string
		qtype uint16
		kid   string
		other string
	}{
		{"games.example", RR_TYPE_A, real, "block"},
		{"ads.example", RR_TYPE_A, real, "block"},
		{"search.example", RR_TYPE_A, real, safe}, // a Permit of an earlier layer comes before Baseline's SafeSearch
		{"redirect.example", RR_TYPE_A, real, redirect},
		{"v4.example", RR_TYPE_AAAA, real6, "nodata"},
		{"video.example", RR_TYPE_A, "block", "block"}, // nothing in the policies
		{"denied.example", RR_TYPE_A, "nxdomain", real},
		{"shared.example", RR_TYPE_A, real, "block"}, // the user permits in the second what a feed of the first blocks
		{"later.example", RR_TYPE_A, "nxdomain", real},
		{"second.example", RR_TYPE_A, "block", real},
		{"x.sub.example", RR_TYPE_A, real, real},
		{"free.example", RR_TYPE_A, real, real},
	} {
		if got := asks(t, f, kid, c.name, c.qtype); got != c.kid {
			t.Errorf("%s with the policies: %s, want %s", c.name, got, c.kid)
		}
		if got := asks(t, f, other, c.name, c.qtype); got != c.other {
			t.Errorf("%s without: %s, want %s", c.name, got, c.other)
		}
	}
}

// A policy's Permit of a name covers its www. name too, and a Deny is for the name alone.
func TestAnExactRuleOfAPolicyIsForItsName(t *testing.T) {
	b := baseline("www.shop2.example", "a.shop2.example", "a.wide.example", "||www.feed.example^")
	b.with(kid, layer("p.kid", []string{"www.feed.example"}, func(l *Layer) {
		l.permits("shop2.example", ".wide.example", "feed.example")
		l.denies("only.example")
	}))
	f := b.open(t)
	for name, want := range map[string]string{"shop2.example": real, "www.shop2.example": real, "a.shop2.example": "block", "www.only.example": real, "only.example": "nxdomain",
		"a.wide.example": real, "www.feed.example": real} {
		if got := asks(t, f, kid, name, RR_TYPE_A); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// Issue #386: the client of a policy that denies .* and permits a few domains gets those alone, one that Baseline blocks and one behind
// a CNAME included; a client without policies gets Baseline's answers. No policy judges a PTR query under in-addr.arpa.
func TestAPolicyBlocksEverythingExceptWhatItPermits(t *testing.T) {
	b := baseline("ads.example", "x.allowed.example")
	b.with(kid, layer("p.kid", nil, func(l *Layer) {
		l.permits(".allowed.example", "shop.example")
		l.own("Patterns", "regex", "", "000001 .*")
		l.DNS["cnameValidation"] = true
	}))
	f := b.open(t)
	for _, c := range []struct{ name, kid, other string }{
		{"allowed.example", real, real},
		{"x.allowed.example", real, "block"},
		{"shop.example", "tracker.example " + real, "tracker.example " + real},
		{"a.shop.example", "nxdomain", real}, // an exact Permit is for its name and its www. name
		{"tracker.example", "nxdomain", real},
		{"ads.example", "nxdomain", "block"},
		{"free.example", "nxdomain", real},
	} {
		for client, want := range map[string]string{kid: c.kid, other: c.other} {
			if got := asks(t, f, client, c.name, RR_TYPE_A); got != want {
				t.Errorf("%s asks for %s: %s, want %s", client, c.name, got, want)
			}
		}
	}
	if got := asks(t, f, kid, "free.example", RR_TYPE_AAAA); got != "nxdomain" {
		t.Errorf("AAAA of a name that is not permitted: %s, want nxdomain", got)
	}
}

// TOP1M permits in a policy: above every feed of the policy, below the administrator's own rules; also as the only
// feature of a policy. In Baseline it spares a name of the groups it is on for, but no more one that the administrator blocked.
func TestTOP1M(t *testing.T) {
	b := baseline("popular.example", "||zone.example^", "rare.example")
	b.set.Top1mEnabled, b.set.Top1m = true, []string{"popular.example", "zone.example", "mine.example", "denied.example", "spared.example"}
	spared := feedOf("Spared", "spared.example")
	spared.Top1m = true
	custom := dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Top1m: true, Rows: []string{"mine.example"}}
	b.set.Feeds = append(b.set.Feeds, spared, custom)
	top := func(l *Layer) {
		l.Set.Top1mEnabled, l.Set.Top1m = true, []string{"popular.example", "zone.example", "denied.example", "handmade.example"}
		for i := range l.Set.Feeds {
			l.Set.Feeds[i].Top1m = true
		}
		l.Set.Feeds = append(l.Set.Feeds, dnsbl.Feed{Name: "Own", Group: "DNSBL_Own", LogFlag: "1", Provenance: "user", Rows: []string{"handmade.example"}})
	}
	b.with(kid, Layer{ID: "p.only", DNS: b.dns, Policy: b.policy, Set: dnsbl.Set{BuiltinLogFlag: "1", PSL: b.set.PSL, Top1mEnabled: true, Top1m: []string{"popular.example", "zone.example"}}})
	b.with(parent, layer("p.groups", []string{"denied.example", "popular.example", "||zone.example^$important", "rare.example"}, func(l *Layer) { top(l); l.denies("denied.example") }))
	f := b.open(t)
	for _, c := range []struct{ client, name, want string }{
		{other, "popular.example", "block"}, {other, "spared.example", real}, {other, "mine.example", "block"},
		{kid, "popular.example", real}, {kid, "www.zone.example", real}, {kid, "a.zone.example", "block"}, {kid, "rare.example", "block"},
		{parent, "popular.example", real}, {parent, "zone.example", real}, {parent, "denied.example", "nxdomain"}, {parent, "handmade.example", "block"}, {parent, "rare.example", "block"},
	} {
		if got := asks(t, f, c.client, c.name, RR_TYPE_A); got != c.want {
			t.Errorf("%s asks %s: %s, want %s", c.client, c.name, got, c.want)
		}
	}
}

// TOP1M is a downloaded list: in a policy too it opens no name that TLD Allow or IDN Blocking of the policy blocks (issue #5943).
func TestTOP1MOfAPolicyYieldsToItsSettings(t *testing.T) {
	b := baseline("popular.example")
	b.with(kid, layer("p.settings", nil, func(l *Layer) {
		l.Set.Top1mEnabled, l.Set.Top1m = true, []string{"popular.example", "popular.net", "xn--bcher-kva.example"}
		l.Policy["tldAllow"], l.Policy["tldAllowGtld"] = true, listOf("tld", "example")
		l.DNS["idnMode"] = "on"
	}))
	f := b.open(t)
	for name, want := range map[string]string{"popular.example": real, "popular.net": "nxdomain", "xn--bcher-kva.example": "nxdomain"} {
		if got := asks(t, f, kid, name, RR_TYPE_A); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// Bypass all permits everything from where it stands: a policy before it still decides, and none after it does, Baseline's
// SafeSearch and No-AAAA included. A temporary bypass of DNSBL Control comes before the first layer.
func TestBypass(t *testing.T) {
	b := baseline("ads.example")
	b.set.SafeSearch = search
	b.dns["control"] = true
	b.noAAAA("v4.example")
	b.with(kid, layer("p.first", []string{"games.example"}, nil)).with(kid, Layer{ID: "p.bypass", Bypass: true}).with(kid, layer("p.last", []string{"late.example"}, nil))
	b.of[parent] = []string{"p.first"}
	f := b.open(t)
	check := func(when, client string, want map[string]string) {
		t.Helper()
		for name, want := range want {
			qtype := uint16(RR_TYPE_A)
			if name == "v4.example" {
				qtype = RR_TYPE_AAAA
			}
			if got := asks(t, f, client, name, qtype); got != want {
				t.Errorf("%s: %s: %s, want %s", when, name, got, want)
			}
		}
	}
	check("Bypass all", kid, map[string]string{"games.example": "block", "late.example": real, "ads.example": real, "search.example": real, "redirect.example": real, "v4.example": real6, "doh.example": real})
	decided := map[string]string{"games.example": "block", "ads.example": "block", "search.example": safe, "redirect.example": redirect, "v4.example": "nodata", "doh.example": "nxdomain"}
	check("no bypass yet", parent, decided)
	if ok, text, err := f.Control("addbypass", strings.ReplaceAll(parent, ".", "-")); !ok || err != nil {
		t.Fatalf("addbypass: %s %v", text, err)
	}
	check("a temporary bypass", parent, map[string]string{"games.example": real, "ads.example": real, "search.example": real, "redirect.example": real, "v4.example": real6, "doh.example": real})
	check("another client meanwhile", other, map[string]string{"ads.example": "block", "search.example": safe})
	if ok, text, err := f.Control("removebypass", strings.ReplaceAll(parent, ".", "-")); !ok || err != nil {
		t.Fatalf("removebypass: %s %v", text, err)
	}
	check("the bypass is removed", parent, decided)
	for _, command := range []string{"addbypass", "removebypass"} {
		if ok, text, err := f.Control(command, strings.ReplaceAll(kid, ".", "-")); !ok || err != nil {
			t.Fatalf("%s: %s %v", command, text, err)
		}
	}
	check("a temporary bypass removed from a client of Bypass all", kid, map[string]string{"games.example": "block", "late.example": real, "ads.example": real})
}

// A feature that a policy turns off is off in every layer after it, for its clients alone; one it does not name goes on.
func TestAFeatureAPolicyTurnsOff(t *testing.T) {
	b := baseline("||top.example^", "topexact.example", "tracker.example")
	b.set.SafeSearch = search
	b.set.Top1mEnabled, b.set.Top1m = true, []string{"top.example", "topexact.example"}
	b.set.Feeds[0].Top1m = true
	b.noAAAA("v4.example")
	b.dns["idnMode"], b.dns["cnameValidation"] = "on", true
	b.policy["tldAllow"], b.policy["tldAllowGtld"] = true, listOf("tld", "example")
	middle := func(l *Layer) { l.noAAAA("mid4.example") }
	cases := []struct {
		off     Features
		name    string
		qtype   uint16
		on, not string
	}{
		{FeatureNoAAAA, "v4.example", RR_TYPE_AAAA, "nodata", real6},
		{FeatureNoAAAA, "mid4.example", RR_TYPE_AAAA, "nodata", real6}, // a policy's between it and Baseline
		{FeatureSafeSearch, "search.example", RR_TYPE_A, safe, real},
		{FeatureSafeSearch, "redirect.example", RR_TYPE_A, redirect, real},
		{FeatureYouTube, "video.example", RR_TYPE_A, "192.0.2.81", real},
		{FeatureDoH, "doh.example", RR_TYPE_A, "nxdomain", real},
		{FeatureTLDAllow, "site.com", RR_TYPE_A, "block", real},
		{FeatureIDN, "xn--bcher-kva.example", RR_TYPE_A, "block", real},
		{FeatureCNAME, "shop.example", RR_TYPE_A, "block", "tracker.example " + real},
		{FeatureTop1m, "top.example", RR_TYPE_A, real, "block"},
		{FeatureTop1m, "topexact.example", RR_TYPE_A, real, "block"},
	}
	offs := []Features{FeatureNoAAAA, FeatureSafeSearch, FeatureYouTube, FeatureDoH, FeatureTLDAllow, FeatureIDN, FeatureCNAME, FeatureTop1m}
	client := func(off Features) string { return fmt.Sprintf("192.0.2.%d", 100+slices.Index(offs, off)) }
	b.with("", layer("p.middle", nil, middle))
	for _, off := range offs {
		id := fmt.Sprintf("p.off%d", off)
		b.with(client(off), layer(id, nil, func(l *Layer) { l.Off = off }))
		b.of[client(off)] = append(b.of[client(off)], "p.middle")
	}
	b.of[kid] = []string{"p.middle"}
	f := b.open(t)
	for _, c := range cases {
		for _, off := range offs {
			want := c.on
			if off == c.off {
				want = c.not
			}
			if got := asks(t, f, client(off), c.name, c.qtype); got != want {
				t.Errorf("%s with feature %d off: %s, want %s", c.name, off, got, want)
			}
		}
		if got := asks(t, f, kid, c.name, c.qtype); got != c.on {
			t.Errorf("%s with none off: %s, want %s", c.name, got, c.on)
		}
	}
}

// CNAME Validation is each layer's own: only a layer with it on blocks the aliases of an answer. What the user permits in any layer lifts
// a feed's block of one (issue #6096), and the permit of the name asked covers its aliases.
func TestTheAliasesOfAnAnswer(t *testing.T) {
	cname := func(l *Layer) { l.DNS["cnameValidation"] = true }
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.blind", []string{"tracker.example"}, nil)) // off: it does not block the alias, and Baseline does
	b.with(parent, layer("p.alias", nil, func(l *Layer) { cname(l); l.permits("tracker.example") }))
	const asked, denied, unseen = "192.0.2.20", "192.0.2.21", "192.0.2.22"
	b.with(asked, layer("p.asked", nil, func(l *Layer) { l.permits("shop.example") }))
	b.with(denied, layer("p.denied", nil, func(l *Layer) {
		cname(l)
		l.denies("tracker.example")
		l.permits("news.example")
	}))
	const pattern = "192.0.2.23" // a regular expression permits the name asked as a domain does
	b.with(pattern, layer("p.pattern", nil, func(l *Layer) {
		cname(l)
		l.denies("tracker.example")
		l.own("Patterns", "regex", "permit", `000001 ^news\.example$`)
	}))
	b.with(unseen, layer("p.unseen", nil, func(l *Layer) { l.permits("tracker.example") })) // off: its Permit counts all the same
	f := b.open(t)
	through := "tracker.example " + real
	for _, round := range []string{"", " again"} {
		for _, c := range []struct{ client, name, want string }{
			{other, "shop.example", "block"}, {kid, "shop.example", "block"}, {parent, "shop.example", through}, {asked, "shop.example", through},
			{asked, "news.example", "block"}, {denied, "shop.example", "nxdomain"}, {denied, "news.example", through},
			{pattern, "shop.example", "nxdomain"}, {pattern, "news.example", through}, {unseen, "shop.example", through},
			{unseen, "tracker.example", real}, {other, "tracker.example", "block"},
		} {
			if got := asks(t, f, c.client, c.name, RR_TYPE_A); got != c.want {
				t.Errorf("%s asks %s%s: %s, want %s", c.client, c.name, round, got, c.want)
			}
		}
	}
}

// One client's verdict never answers another: whoever asks first, whether the cache is filled or not, and at the same time. Run with
// -race.
func TestNoClientGetsAnothersVerdict(t *testing.T) {
	newDecider := func() *Frontend {
		b := baseline("ads.example", "tracker.example")
		b.dns["cnameValidation"] = true
		b.set.SafeSearch = search
		b.with(kid, layer("p.kid", []string{"games.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true; l.denies("order.example") }))
		b.with(parent, layer("p.parent", nil, func(l *Layer) {
			l.DNS["cnameValidation"] = true
			l.permits("ads.example", "tracker.example", "order.example")
			l.Off = FeatureSafeSearch
		}))
		b.of["192.0.2.13"] = []string{"p.kid", "p.parent"}
		b.of["192.0.2.14"] = []string{"p.parent", "p.kid"}
		return b.open(t)
	}
	through := "tracker.example " + real
	want := map[string]map[string]string{
		"ads.example":    {kid: "block", parent: real, other: "block", "192.0.2.13": real, "192.0.2.14": real},
		"games.example":  {kid: "block", parent: real, other: real, "192.0.2.13": "block", "192.0.2.14": "block"},
		"order.example":  {kid: "nxdomain", parent: real, other: real, "192.0.2.13": "nxdomain", "192.0.2.14": real}, // the first policy decides
		"shop.example":   {kid: "block", parent: through, other: "block", "192.0.2.13": through, "192.0.2.14": through},
		"search.example": {kid: safe, parent: real, other: safe, "192.0.2.13": real, "192.0.2.14": real},
	}
	clients := []string{kid, parent, other, "192.0.2.13", "192.0.2.14"}
	for first := range clients {
		f := newDecider()
		order := slices.Concat(clients[first:], clients[:first], clients)
		for _, client := range order {
			for name, want := range want {
				if got := asks(t, f, client, name, RR_TYPE_A); got != want[client] {
					t.Errorf("%s asks %s after %v: %s, want %s", client, name, order[:slices.Index(order, client)], got, want[client])
				}
			}
		}
	}
	f := newDecider()
	t.Run("at once", func(t *testing.T) {
		for i := range 200 {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				client := clients[i%len(clients)]
				for name, want := range want {
					if got := asks(t, f, client, name, RR_TYPE_A); got != want[client] {
						t.Errorf("%s asks %s beside the others: %s, want %s", client, name, got, want[client])
					}
				}
			})
		}
	})
}

// A query keeps the policies and the generation it began with, also when both change before its answer comes back, and the next query
// has the new ones.
func TestAQueryKeepsItsPoliciesAndItsGeneration(t *testing.T) {
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.permit", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; l.permits("tracker.example") }))
	f := b.open(t)
	wire := queryWire(t, "shop.example.", dnswire.RD)
	change := func(then func()) string {
		answer := upstream(t)
		reply := parse(t, f.Resolve(wire, kid, func(wire []byte) []byte { then(); return answer(wire) }, "UDP", "192.0.2.1", "em0"))
		return fmt.Sprint(len(reply.Answers))
	}
	if got := change(func() { b.of = map[string][]string{} }); got != "2" { // a Schedule ends
		t.Errorf("a query whose policy ended meanwhile has %s answers, want its alias and its address", got)
	}
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "block" {
		t.Errorf("the next one: %s, want block", got)
	}
	b.of = map[string][]string{kid: {"p.permit"}}
	if got := change(func() {
		b.layers = nil
		b.write(t)
		if err := f.Reload(nil); err != nil {
			t.Error(err)
		}
	}); got != "2" {
		t.Errorf("a query during an Update has %s answers, want its alias and its address", got)
	}
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "block" { // who it applies to still names the policy, whose layer is gone
		t.Errorf("after the Update: %s, want block", got)
	}
}

// A temporary unlock lifts a block of any layer but decides nothing, so SafeSearch of a later one goes on; a temporary lock takes back a
// Permit of any layer.
func TestTemporaryUnlocksAndLocksReachThePolicies(t *testing.T) {
	b := baseline("ads.example", "games.example")
	b.set.SafeSearch = search
	b.with(kid, layer("p.kid", []string{"search.example"}, func(l *Layer) {
		l.denies("games.example")
		l.permits("ads.example")
	}))
	f := b.open(t)
	check := func(when string, want map[string]string) {
		t.Helper()
		for name, want := range want {
			if got := asks(t, f, kid, name, RR_TYPE_A); got != want {
				t.Errorf("%s: %s: %s, want %s", when, name, got, want)
			}
		}
	}
	before := map[string]string{"games.example": "nxdomain", "search.example": "block", "ads.example": real}
	check("before", before)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "games.example"}, {Domain: "search.example"}, {Domain: "ads.example", Lock: true}})
	check("unlocked and locked", map[string]string{"games.example": real, "search.example": safe, "ads.example": "block"})
	f.SetUnlocks(nil)
	check("after", before)
}

// Issue #6271: the Alerts page unlocks and relocks the name that the client asked for. That lifts, or puts back, its block also where a
// wildcard above the name or a CNAME target is what is listed, of Baseline and of a policy. An unlock reaches the name and its www., a lock
// the name and every name below it; no other name changes. The locks here are of Baseline's Whitelist; for a policy's, see the test above.
func TestAnUnlockOrALockOfTheNameAskedReachesNoOther(t *testing.T) {
	b := baseline("tracker.example", "||wild.example^")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.kid", nil, func(l *Layer) {
		l.DNS["cnameValidation"] = true
		l.denies("tracker.example", ".wild.example")
	}))
	listed := map[string]string{"ads.wild.example": real, "x.wild.example": real, "sub.ads.wild.example": real, "www.ads.wild.example": real,
		"tracker.example": real, "shop.example": "tracker.example " + real, "news.example": "tracker.example " + real,
		"banner.example": "cdn.wild.example " + real, "photo.example": "cdn.wild.example " + real}
	// every name is blocked, or resolves where blocked is ""; those in changed do the opposite
	check := func(f *Frontend, when, client, blocked string, changed ...string) {
		t.Helper()
		for name, resolved := range listed {
			want := blocked
			switch {
			case slices.Contains(changed, name) && blocked == "":
				want = "block"
			case slices.Contains(changed, name) || blocked == "":
				want = resolved
			}
			if got := asks(t, f, client, name, RR_TYPE_A); got != want {
				t.Errorf("%s: %s asks %s: %s, want %s", when, client, name, got, want)
			}
		}
	}
	f := b.open(t)
	asked := []string{"ads.wild.example", "shop.example", "banner.example"}
	for client, blocked := range map[string]string{other: "block", kid: "nxdomain"} {
		check(f, "before", client, blocked)
		for _, name := range asked {
			f.SetUnlocks([]dnsbl.Unlock{{Domain: name}})
			check(f, "unlocked "+name, client, blocked, name, "www."+name)
		}
		f.SetUnlocks(nil)
		check(f, "locked again", client, blocked)
	}

	b = baseline("tracker.example", "||wild.example^")
	b.dns["cnameValidation"] = true
	b.permits(".wild.example", "tracker.example")
	f = b.open(t)
	check(f, "whitelisted", other, "")
	for _, name := range asked {
		f.SetUnlocks([]dnsbl.Unlock{{Domain: name, Lock: true}})
		check(f, "relocked "+name, other, "", name, "www."+name, "sub."+name)
	}
}

// DNSBL Control's disable stops the blocks of every layer, and nothing else of them.
func TestDisablingDNSBLReachesThePolicies(t *testing.T) {
	b := baseline("ads.example")
	b.dns["control"] = true
	b.with(kid, layer("p.kid", []string{"games.example"}, func(l *Layer) { l.Set.SafeSearch = search }))
	f := b.open(t)
	for _, c := range []struct{ command, games, ads string }{{"", "block", "block"}, {"disable", real, real}, {"enable", "block", "block"}} {
		if c.command != "" {
			if ok, text, err := f.Control(c.command); !ok || err != nil {
				t.Fatalf("%s: %s %v", c.command, text, err)
			}
		}
		if games, ads, search := asks(t, f, kid, "games.example", RR_TYPE_A), asks(t, f, kid, "ads.example", RR_TYPE_A), asks(t, f, kid, "search.example", RR_TYPE_A); games != c.games || ads != c.ads || search != safe {
			t.Errorf("after %q: the policy's %s, Baseline's %s, SafeSearch %s, want %s, %s, %s", c.command, games, ads, search, c.games, c.ads, safe)
		}
	}
}

// A block that only a policy makes works while Baseline has nothing to block by.
func TestAPolicyBlocksWhereBaselineHasNothing(t *testing.T) {
	b := baseline()
	b.set.Feeds = nil
	f := b.with(kid, layer("p.kid", []string{"games.example"}, nil)).open(t)
	if got := asks(t, f, kid, "games.example", RR_TYPE_A); got != "block" {
		t.Errorf("%s, want block", got)
	}
}

// The log says which policy decided, how and by what; a row that Baseline alone decided is as it was.
func TestTheLogSaysWhichPolicyDecided(t *testing.T) {
	b := baseline("ads.example", "tracker.example")
	b.set.SafeSearch = append(slices.Clone(search), dnsbl.SafeSearch{Host: "news.example", A: "cname", AAAA: "strict.example", List: "safesearch"})
	b.dns["cnameValidation"] = true
	b.with(other, layer("p.alias", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; l.permits("tracker.example") }))
	b.with(kid, layer("p.first", []string{"games.example"}, func(l *Layer) {
		l.denies(".denied.example")
		l.permits("fine.example", ".wide.example")
		l.own("Patterns", "regex", "permit", `000001 ^cdn[0-9]\.example$`)
		l.Set.SafeSearch = []dnsbl.SafeSearch{{Host: "own.example", A: "192.0.2.90", List: "safesearch"}}
		l.noAAAA("v4.example")
		l.Set.Feeds[0].LogFlag = "1"
	}))
	b.with(kid, Layer{ID: "p.bypass", Bypass: true})
	b.of[parent] = []string{"p.first"}
	f := b.open(t)
	for _, c := range []struct {
		client, name string
		qtype        uint16
		row          string // its end
		kind         string
	}{
		{kid, "games.example", RR_TYPE_A, "games.example,Kids,+,A,UDP,192.0.2.1,em0,p.first", "DNSBL-python"},
		{kid, "a.denied.example", RR_TYPE_A, "denied.example,Denies,+,A,UDP,192.0.2.1,em0,p.first", "DNSBL-python"},
		{kid, "fine.example", RR_TYPE_A, "em0,p.first,permit,fine.example", "DNS-reply"},
		{kid, "a.wide.example", RR_TYPE_A, "em0,p.first,permit,.wide.example", "DNS-reply"},
		{kid, "cdn7.example", RR_TYPE_A, "em0,p.first,permit,Patterns#regex_1", "DNS-reply"},
		{kid, "own.example", RR_TYPE_A, "em0,p.first,safesearch,own.example", "DNS-reply"},
		{kid, "v4.example", RR_TYPE_AAAA, "em0,p.first,noaaaa,v4.example", "DNS-reply"},
		{other, "shop.example", RR_TYPE_A, "em0,p.alias,permit,tracker.example", "DNS-reply"},
		{other, "news.example", RR_TYPE_A, "", ""}, // the policy permits its alias, then SafeSearch of Baseline answers, which has no row
		{kid, "ads.example", RR_TYPE_A, "em0,p.bypass,bypass,", "DNS-reply"},
		{parent, "ads.example", RR_TYPE_A, "ads.example,Base,+,A,UDP,192.0.2.1,em0", "DNSBL-python"},
		{parent, "free.example", RR_TYPE_A, "em0", "DNS-reply"},
		{other, "ads.example", RR_TYPE_A, "ads.example,Base,+,A,UDP,192.0.2.1,em0", "DNSBL-python"},
	} {
		b.rowsMu.Lock()
		b.rows = nil
		b.rowsMu.Unlock()
		asks(t, f, c.client, c.name, c.qtype)
		b.rowsMu.Lock()
		rows := slices.Clone(b.rows)
		b.rowsMu.Unlock()
		if c.row == "" {
			if len(rows) != 0 {
				t.Errorf("%s asks %s: %q, want no row", c.client, c.name, rows)
			}
			continue
		}
		if len(rows) != 1 || !strings.HasPrefix(rows[0], c.kind) || !strings.HasSuffix(rows[0], ","+c.row) {
			t.Errorf("%s asks %s: %q, want one %s row ending in %q", c.client, c.name, rows, c.kind, c.row)
		}
	}
}

// A Deny of a policy, of a name alone or of a whole domain, is counted under the group of its Custom Source.
func TestADenyOfAPolicyIsCountedUnderItsGroup(t *testing.T) {
	b := baseline().with(kid, layer("p.kid", nil, func(l *Layer) { l.denies("bad.example", ".worse.example") }))
	m := b.open(t).module
	snap := m.snapshot.Load().layers["p.kid"]
	for _, name := range []string{"bad.example", "a.worse.example"} {
		d := evaluateDomain(name, name, "example", false, m.evaluateCfg(snap), snap.containers())
		if d.groupOwner != "DNSBL_Own" || d.groupOrigin != "custom" {
			t.Errorf("%s is counted under (%s, %s)", name, d.groupOwner, d.groupOrigin)
		}
	}
}

// While DNSBL Control has DNSBL off, a policy raises no IDN alert, as Baseline raises none.
func TestNoAlertWhileDNSBLIsOff(t *testing.T) {
	const name = "xn--pple-43d.example" // a Cyrillic letter among Latin ones
	b := baseline()
	b.dns["control"] = true
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.DNS["idnMode"], l.DNS["idnBlockMalicious"] = "confusable", false }))
	f := b.open(t)
	alerts := func() []string {
		b.rowsMu.Lock()
		defer b.rowsMu.Unlock()
		return slices.DeleteFunc(slices.Clone(b.rows), func(row string) bool { return !strings.Contains(row, "Homoglyph_Alert") })
	}
	if ok, text, err := f.Control("disable"); !ok || err != nil {
		t.Fatal(text, err)
	}
	asks(t, f, kid, name, RR_TYPE_A)
	if rows := alerts(); len(rows) != 0 {
		t.Errorf("%q while DNSBL is off", rows)
	}
	if ok, text, err := f.Control("enable"); !ok || err != nil {
		t.Fatal(text, err)
	}
	asks(t, f, kid, name, RR_TYPE_A)
	if rows := alerts(); len(rows) != 1 || !strings.Contains(rows[0], ",Homoglyph_Alert,") || !strings.HasSuffix(rows[0], ",p.kid") {
		t.Errorf("%q once it is on again, want 1 alert that names the policy", rows)
	}
}

// DS and DNSKEY of a name go where its address goes: a policy that permits the name permits them, and one that turned TOP1M off has them
// asked of Unbound where only an exact entry that TOP1M had spared blocks the name (issue #4606).
func TestDSFollowsTheNamesVerdict(t *testing.T) {
	b := baseline("||perm.example^")
	spared := feedOf("Spared", "popular.example")
	spared.Top1m = true
	b.set.Feeds = append(b.set.Feeds, spared)
	b.set.Top1mEnabled, b.set.Top1m = true, []string{"popular.example"}
	b.with(kid, layer("p.kid", []string{"perm.example"}, func(l *Layer) { l.permits("perm.example"); l.Off = FeatureTop1m }))
	f := b.open(t)
	for _, name := range []string{"perm.example", "popular.example"} {
		for _, qtype := range []uint16{RR_TYPE_DS, RR_TYPE_DNSKEY} {
			b.rows = nil
			asks(t, f, kid, name, qtype)
			if len(b.rows) != 1 || !strings.HasPrefix(b.rows[0], "DNS-reply") {
				t.Errorf("type %d of %s: %q, want Unbound's answer", qtype, name, b.rows)
			}
		}
	}
	for name, want := range map[string]string{"perm.example": real, "popular.example": "block"} { // before-state: the names themselves
		if got := asks(t, f, kid, name, RR_TYPE_A); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// TOP1M turned off brings back the blocks it spared, also where it had spared every exact entry there is.
func TestTOP1MOffWhereItSparedEverything(t *testing.T) {
	b := baseline("popular.example")
	b.set.Feeds[0].Top1m, b.set.Top1mEnabled, b.set.Top1m = true, true, []string{"popular.example"}
	f := b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Off = FeatureTop1m })).open(t)
	if got := asks(t, f, other, "popular.example", RR_TYPE_A); got != real {
		t.Errorf("with TOP1M: %s", got)
	}
	if got := asks(t, f, kid, "popular.example", RR_TYPE_A); got != "block" {
		t.Errorf("without it: %s, want block", got)
	}
}

// Scenario (#5744): whom pfB-DNS permits every domain is told: the policies that bypass all, and the bypass list with what a command holds. Core
// is told of each change, the end of a timed bypass included.
func TestTheBypassIsToldWithEachChange(t *testing.T) {
	b := baseline("ads.example")
	b.dns, b.policy = controlSettings("198.51.100.0/24", "198.51.100.7")
	b.with(kid, layer("p.first", []string{"games.example"}, nil)).with(kid, Layer{ID: "p.bypass", Bypass: true})
	b.write(t)
	told := 0
	f := openOK(t, Options{LogDir: testLogDir, StatsDir: t.TempDir(), Snapshot: b.path, DNS: b.dns, Policy: b.policy, Published: func() { told++ }})
	timers := &ctlTimers{}
	f.module.afterFunc = timers.afterFunc
	is := func(when string, want ...string) {
		t.Helper()
		got := f.Bypass()
		list := []string{}
		for _, p := range got.List {
			list = append(list, p.String())
		}
		slices.Sort(list)
		if !slices.Equal(list, want) || !slices.Equal(got.Policies, []string{"p.bypass"}) || string(got.Clients) != "{}" || told == 0 {
			t.Errorf("%s: %q by the policies %q of %s, told %d times; want %q by p.bypass", when, list, got.Policies, got.Clients, told, want)
		}
		told = 0
	}
	is("at the start", "198.51.100.0/24", "198.51.100.7/32")
	if ok, text, err := f.Control("addbypass", parent, "60"); !ok || err != nil {
		t.Fatalf("addbypass: %s %v", text, err)
	}
	is("a temporary bypass", "192.0.2.11/32", "198.51.100.0/24", "198.51.100.7/32")
	timers.fire(t, 0)
	is("its end", "198.51.100.0/24", "198.51.100.7/32")
}
