package decider

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// ruleKinds are the ways a layer has a rule for a name, by strength: a user's, a setting's block, TOP1M and a feed's (issue #6096).
var ruleKinds = []struct {
	name     string
	strength int
	permits  bool
	policy   bool // only a policy's permits by it: in Baseline TOP1M filters the groups that have it on
	add      func(set *dnsbl.Set, policy map[string]any, name string)
}{
	{"user allow", 3, true, false, func(set *dnsbl.Set, _ map[string]any, name string) { set.Whitelist = append(set.Whitelist, name) }},
	{"Custom Source allow", 3, true, false, func(set *dnsbl.Set, _ map[string]any, name string) { custom(set, "@@||"+name+"^") }},
	{"Custom Source block", 3, false, false, func(set *dnsbl.Set, _ map[string]any, name string) { custom(set, name) }},
	{"Regex List block", 3, false, false, func(_ *dnsbl.Set, policy map[string]any, name string) {
		policy["regex"], policy["regexList"] = true, listOf("pattern", "^"+name+"$")
	}},
	{"TLD Allow block", 2, false, false, func(_ *dnsbl.Set, policy map[string]any, _ string) {
		policy["tldAllow"], policy["tldAllowGtld"] = true, listOf("tld", "com")
	}},
	{"TOP1M", 1, true, true, func(set *dnsbl.Set, _ map[string]any, name string) {
		set.Top1mEnabled, set.Top1m = true, []string{name}
	}},
	{"feed allow", 1, true, false, func(set *dnsbl.Set, _ map[string]any, name string) { feedRow(set, "@@||"+name+"^") }},
	{"important feed allow", 1, true, false, func(set *dnsbl.Set, _ map[string]any, name string) { feedRow(set, "@@||"+name+"^$important") }},
	{"feed block", 1, false, false, func(set *dnsbl.Set, _ map[string]any, name string) { feedRow(set, name) }},
	{"important feed block", 1, false, false, func(set *dnsbl.Set, _ map[string]any, name string) { feedRow(set, "||"+name+"^$important") }},
}

func custom(set *dnsbl.Set, row string) {
	set.Feeds = append(set.Feeds, dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Rows: []string{row}})
}

func feedRow(set *dnsbl.Set, row string) { set.Feeds = append(set.Feeds, feedOf("Rule", row)) }

// Scenario (#6096): two layers of a client have a rule for the same name. GIVEN each pair of kinds, in two policies and in a policy and
// Baseline, WHEN the client asks, THEN the stronger kind decides, and between equals the earlier layer; whoever has Baseline alone gets
// what Baseline says.
func TestTheStrongestRuleOfAnyLayerDecides(t *testing.T) {
	const name = "name.example"
	client := func(first, second int) string { return fmt.Sprintf("198.51.100.%d", 1+first*len(ruleKinds)+second) }
	policies := func(b *layered, id string) (ids []string) { // one of each kind
		for i, kind := range ruleKinds {
			ids = append(ids, fmt.Sprintf("p.%s%d", id, i))
			b.with("", layer(ids[i], nil, func(l *Layer) { kind.add(&l.Set, l.Policy, name) }))
		}
		return ids
	}
	check := func(f *Frontend, first, second int, where string) {
		t.Helper()
		winner := ruleKinds[first]
		if ruleKinds[second].strength > winner.strength {
			winner = ruleKinds[second]
		}
		for _, cache := range []string{"", " again"} {
			if got := asks(t, f, client(first, second), name, RR_TYPE_A); (got == real) != winner.permits {
				t.Errorf("%s in a policy, %s in %s%s: %s, but the %s decides", ruleKinds[first].name, ruleKinds[second].name, where, cache, got, winner.name)
			}
		}
	}

	b := baseline()
	firsts, seconds := policies(b, "first"), policies(b, "second")
	for i := range firsts {
		for j := range seconds {
			b.of[client(i, j)] = []string{firsts[i], seconds[j]}
		}
	}
	f := b.open(t)
	for i := range firsts {
		for j := range seconds {
			check(f, i, j, "a second policy")
		}
	}
	for j, second := range ruleKinds {
		if second.policy {
			continue
		}
		b := baseline()
		second.add(&b.set, b.policy, name)
		for i, id := range policies(b, "first") {
			b.of[client(i, j)] = []string{id}
		}
		f := b.open(t)
		for i := range ruleKinds {
			check(f, i, j, "Baseline")
		}
		if got := asks(t, f, other, name, RR_TYPE_A); (got == real) != second.permits {
			t.Errorf("%s in Baseline, for a client without policies: %s", second.name, got)
		}
	}
}

// Scenario (#6096): SafeSearch and No AAAA change an answer; they neither block nor permit. A block before them, or beside SafeSearch, and
// any block of the user win over SafeSearch; what the user permits in an earlier policy is exempt, and what a feed or TOP1M permits is not.
func TestTheAnswerChangingFeaturesBetweenTheLayers(t *testing.T) {
	top := func(l *Layer, names ...string) { l.Set.Top1mEnabled, l.Set.Top1m = true, names }
	for _, c := range []struct {
		what         string
		first        func(l *Layer)
		base         func(b *layered)
		name         string
		qtype        uint16
		want, others string
	}{
		{"a user's permit before", func(l *Layer) { l.Set.Whitelist = []string{"search.example"} }, func(b *layered) { b.set.SafeSearch = search }, "search.example", RR_TYPE_A, real, safe},
		{"a feed's exception before", func(l *Layer) { feedRow(&l.Set, "@@||search.example^") }, func(b *layered) { b.set.SafeSearch = search }, "search.example", RR_TYPE_A, safe, safe},
		{"TOP1M before", func(l *Layer) { top(l, "redirect.example") }, func(b *layered) { b.set.SafeSearch = search }, "redirect.example", RR_TYPE_A, redirect, redirect},
		{"a feed's block before", func(l *Layer) { feedRow(&l.Set, "search.example") }, func(b *layered) { b.set.SafeSearch = search }, "search.example", RR_TYPE_A, "block", safe},
		{"a feed's block before, lifted after", func(l *Layer) { feedRow(&l.Set, "search.example") }, func(b *layered) { b.set.SafeSearch, b.set.Whitelist = search, []string{"search.example"} },
			"search.example", RR_TYPE_A, safe, safe},
		{"a permit after", func(l *Layer) { l.Set.SafeSearch = search }, func(b *layered) { b.set.Whitelist = []string{"search.example"} }, "search.example", RR_TYPE_A, safe, real},
		{"a feed's block after", func(l *Layer) { l.Set.SafeSearch = search }, func(b *layered) { feedRow(&b.set, "search.example") }, "search.example", RR_TYPE_A, safe, "block"},
		{"a user's block after", func(l *Layer) { l.Set.SafeSearch = search }, func(b *layered) { custom(&b.set, "search.example") }, "search.example", RR_TYPE_A, "block", "block"},
		{"a user's block after a redirect", func(l *Layer) { l.Set.SafeSearch = search }, func(b *layered) { custom(&b.set, "redirect.example") }, "redirect.example", RR_TYPE_A, "block", "block"},
		{"No AAAA after a feed's exception", func(l *Layer) { feedRow(&l.Set, "@@||v4.example^") }, func(b *layered) { b.dns["noAaaa"], b.dns["noAaaaList"] = true, listOf("domain", "v4.example") },
			"v4.example", RR_TYPE_AAAA, "nodata", "nodata"},
		{"No AAAA after a user's permit", func(l *Layer) { l.Set.Whitelist = []string{"v4.example"} }, func(b *layered) { b.dns["noAaaa"], b.dns["noAaaaList"] = true, listOf("domain", "v4.example") },
			"v4.example", RR_TYPE_AAAA, real6, "nodata"},
		{"No AAAA after a feed's block that Baseline lifts", func(l *Layer) { feedRow(&l.Set, "v4.example") }, func(b *layered) {
			b.set.Whitelist = []string{"v4.example"}
			b.dns["noAaaa"], b.dns["noAaaaList"] = true, listOf("domain", "v4.example")
		}, "v4.example", RR_TYPE_AAAA, "nodata", "nodata"},
		{"No AAAA after a feed's block", func(l *Layer) { feedRow(&l.Set, "v4.example") }, func(b *layered) { b.dns["noAaaa"], b.dns["noAaaaList"] = true, listOf("domain", "v4.example") },
			"v4.example", RR_TYPE_AAAA, "block", "nodata"},
	} {
		b := baseline()
		c.base(b)
		f := b.with(kid, layer("p.first", nil, c.first)).open(t)
		for client, want := range map[string]string{kid: c.want, other: c.others} {
			if got := asks(t, f, client, c.name, c.qtype); got != want {
				t.Errorf("%s: %s gets %s, want %s", c.what, client, got, want)
			}
		}
	}
}

// Scenario (#6096): shop.example is a CNAME of tracker.example. Each target is judged across the layers as a name is, and a permit of the name
// asked covers it against blocks that are no stronger.
func TestTheStrongestRuleDecidesACNAMETarget(t *testing.T) {
	through := "tracker.example " + real
	for _, c := range []struct {
		what  string
		first func(l *Layer)
		base  func(b *layered)
		want  string
	}{
		{"a feed's exception for it, blocked by the user after", func(l *Layer) { feedRow(&l.Set, "@@||tracker.example^") }, func(b *layered) { custom(&b.set, "tracker.example") }, "block"},
		{"a feed's exception for it, listed by a feed after", func(l *Layer) { feedRow(&l.Set, "@@||tracker.example^") }, func(b *layered) { feedRow(&b.set, "tracker.example") }, through},
		{"a feed's exception for the name, listed by a feed after", func(l *Layer) { feedRow(&l.Set, "@@||shop.example^") }, func(b *layered) { feedRow(&b.set, "tracker.example") }, through},
		{"a feed's exception for the name, blocked by the user after", func(l *Layer) { feedRow(&l.Set, "@@||shop.example^") }, func(b *layered) { custom(&b.set, "tracker.example") }, "block"},
		{"listed by a feed, whitelisted in Baseline", func(l *Layer) { feedRow(&l.Set, "tracker.example") }, func(b *layered) { b.set.Whitelist = []string{"tracker.example"} }, through},
		{"listed by a feed, the name whitelisted in Baseline", func(l *Layer) { feedRow(&l.Set, "tracker.example") }, func(b *layered) { b.set.Whitelist = []string{"shop.example"} }, through},
		{"the name and it listed by a feed, the name whitelisted in Baseline", func(l *Layer) { feedRow(&l.Set, "tracker.example"); feedRow(&l.Set, "shop.example") },
			func(b *layered) { b.set.Whitelist = []string{"shop.example"} }, through},
		{"denied by the policy, the name whitelisted in Baseline", func(l *Layer) { l.Deny = []string{"tracker.example"} }, func(b *layered) { b.set.Whitelist = []string{"shop.example"} }, "nxdomain"},
	} {
		b := baseline()
		b.dns["cnameValidation"] = true
		c.base(b)
		f := b.with(kid, layer("p.first", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; c.first(l) })).open(t)
		for _, cache := range []string{"", " again"} {
			if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != c.want {
				t.Errorf("%s%s: %s, want %s", c.what, cache, got, c.want)
			}
		}
	}
}

// Scenario (#6096): what a stronger rule of a later layer does ends with what takes it away: a temporary lock, DNSBL Control's disable, a
// policy that bypasses all before it, or a feature that an earlier policy turned off.
func TestWhatALaterLayerCannotDo(t *testing.T) {
	b := baseline("ads.example")
	b.dns["control"] = true
	b.set.Whitelist = []string{"games.example"}
	b.policy["regex"], b.policy["regexList"] = true, listOf("pattern", `^beacon\.`)
	b.with(kid, layer("p.kid", []string{"games.example", "@@||beacon.example^"}, nil))
	b.with(parent, layer("p.parent", []string{"games.example"}, nil)).with(parent, Layer{ID: "p.bypass", Bypass: true})
	b.with("192.0.2.13", layer("p.off", []string{"@@||beacon.example^"}, func(l *Layer) { l.Off = FeatureRegex }))
	f := b.open(t)
	check := func(when, client, name, want string) {
		t.Helper()
		if got := asks(t, f, client, name, RR_TYPE_A); got != want {
			t.Errorf("%s: %s asks %s: %s, want %s", when, client, name, got, want)
		}
	}
	check("whitelisted in Baseline", kid, "games.example", real)
	check("Bypass all before Baseline", parent, "games.example", "block")
	check("the Regex List of Baseline", kid, "beacon.example", "block")
	check("the Regex List of Baseline, turned off", "192.0.2.13", "beacon.example", real)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "games.example", Lock: true}})
	check("locked", kid, "games.example", "block")
	f.SetUnlocks(nil)
	check("the lock ended", kid, "games.example", real)
	if ok, text, err := f.Control("disable"); !ok || err != nil {
		t.Fatal(text, err)
	}
	check("DNSBL disabled", kid, "beacon.example", real)
}

// A Baseline that only permits lifts the feed's block of a policy too.
func TestAWhitelistAloneInBaselineReachesThePolicies(t *testing.T) {
	b := baseline()
	b.set.Feeds, b.set.Whitelist = nil, []string{"games.example"}
	f := b.with(kid, layer("p.kid", []string{"games.example"}, nil)).open(t)
	if got := asks(t, f, kid, "games.example", RR_TYPE_A); got != real {
		t.Errorf("%s, want %s", got, real)
	}
}

// Scenario (#6096): more layers than two, and locks. Each case names a rule that a layer adds and what it may not change.
func TestTheMergeOfSeveralLayers(t *testing.T) {
	rows := func(rows ...string) func(l *Layer) {
		return func(l *Layer) {
			for _, row := range rows {
				feedRow(&l.Set, row)
			}
		}
	}
	allows := func(names ...string) func(l *Layer) { return func(l *Layer) { l.Set.Whitelist = names } }
	searches := func(l *Layer) { l.Set.SafeSearch = search }
	otherSearch := func(l *Layer) {
		l.Set.SafeSearch = []dnsbl.SafeSearch{{Host: "search.example", A: "192.0.2.99", List: "safesearch"}}
	}
	noAAAA := func(l *Layer) { l.DNS["noAaaa"], l.DNS["noAaaaList"] = true, listOf("domain", "v4.example") }
	tldAllow := func(b *layered) { b.policy["tldAllow"], b.policy["tldAllowGtld"] = true, listOf("tld", "com") }
	nothing := func(*layered) {}
	through := "tracker.example " + real
	const homoglyph = "xn--pple-43d.example" // a Cyrillic letter among Latin ones
	for _, c := range []struct {
		what   string
		layers []func(l *Layer)
		base   func(b *layered)
		lock   string
		name   string
		qtype  uint16
		want   string
	}{
		{"a lock on the target of a name that Baseline permits", []func(l *Layer){rows("tracker.example")}, func(b *layered) { b.set.Whitelist = []string{"shop.example"} }, "tracker.example", "shop.example", RR_TYPE_A, "block"},
		{"a lock on the target of a name that a policy permits", []func(l *Layer){allows("shop.example")}, func(b *layered) { feedRow(&b.set, "tracker.example") }, "tracker.example", "shop.example", RR_TYPE_A, "block"},
		{"a lock on a target that nothing blocks", []func(l *Layer){allows("shop.example")}, nothing, "tracker.example", "shop.example", RR_TYPE_A, through},
		{"a feed's exception for the target of a name the user permits", []func(l *Layer){func(l *Layer) { allows("shop.example")(l); feedRow(&l.Set, "@@||tracker.example^") }},
			func(b *layered) { custom(&b.set, "tracker.example") }, "", "shop.example", RR_TYPE_A, through},

		{"SafeSearch after a feed's block, before a setting's", []func(l *Layer){rows("search.example"), searches}, tldAllow, "", "search.example", RR_TYPE_A, "block"},
		{"SafeSearch after a feed's block that did not decide", []func(l *Layer){rows("@@||search.example^"), rows("search.example"), searches}, tldAllow, "", "search.example", RR_TYPE_A, safe},
		{"SafeSearch after a feed's block that Baseline lifts", []func(l *Layer){rows("search.example"), searches}, func(b *layered) { b.set.Whitelist = []string{"search.example"} }, "", "search.example", RR_TYPE_A, safe},
		{"SafeSearch in two layers", []func(l *Layer){searches, otherSearch}, nothing, "", "search.example", RR_TYPE_A, safe},
		{"SafeSearch before No AAAA", []func(l *Layer){searches, func(l *Layer) { l.DNS["noAaaa"], l.DNS["noAaaaList"] = true, listOf("domain", "search.example") }}, nothing, "", "search.example", RR_TYPE_AAAA, "2001:db8::80"},
		{"a redirect whose target a later feed lists", []func(l *Layer){searches}, func(b *layered) { feedRow(&b.set, "strict.example") }, "", "redirect.example", RR_TYPE_A, redirect},
		{"No AAAA after a feed's block, before a setting's", []func(l *Layer){rows("v4.example"), noAAAA}, tldAllow, "", "v4.example", RR_TYPE_AAAA, "block"},
		{"No AAAA after a feed's block that did not decide", []func(l *Layer){rows("@@||v4.example^"), rows("v4.example"), noAAAA}, tldAllow, "", "v4.example", RR_TYPE_AAAA, "nodata"},

		{"a feed's exception, for a name that Baseline's feed lists and its TLD Allow blocks", []func(l *Layer){rows("@@||name.example^")},
			func(b *layered) { tldAllow(b); feedRow(&b.set, "name.example") }, "", "name.example", RR_TYPE_A, "block"},
		{"a block, for a name that Baseline alerts of", []func(l *Layer){rows(homoglyph)}, func(b *layered) { b.dns["idnMode"], b.dns["idnBlockMalicious"] = "confusable", false }, "", homoglyph, RR_TYPE_A, "block"},
	} {
		b := baseline()
		b.dns["cnameValidation"] = true
		c.base(b)
		for i, edit := range c.layers {
			b.with(kid, layer(fmt.Sprint("p.", i), nil, func(l *Layer) { l.DNS["cnameValidation"] = true; edit(l) }))
		}
		f := b.open(t)
		if c.lock != "" {
			f.SetUnlocks([]dnsbl.Unlock{{Domain: c.lock, Lock: true}})
		}
		for _, cache := range []string{"", " again"} {
			if got := asks(t, f, kid, c.name, c.qtype); got != c.want {
				t.Errorf("%s%s: %s, want %s", c.what, cache, got, c.want)
			}
		}
		b.rowsMu.Lock()
		for _, row := range b.rows {
			if strings.Contains(row, "Homoglyph_Alert") {
				t.Errorf("%s: alerts beside the block: %s", c.what, row)
			}
		}
		b.rowsMu.Unlock()
	}
}

// The trace names the Permit of Baseline that lifts a policy's block of a CNAME target, as it names a policy's.
func TestATraceNamesTheBaselinePermitOfACNAMETarget(t *testing.T) {
	b := baseline()
	b.dns["cnameValidation"], b.set.Whitelist = true, []string{"tracker.example"}
	b.with(kid, layer("p.kid", []string{"tracker.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
	f := b.open(t)
	got := tracesIn(t, f, kid, "shop.example", RR_TYPE_A, upstream(t), func(_ []byte, a netip.Addr) []string { return b.of[a.String()] })
	if want := (Decided{"", "permit", "tracker.example"}); got.Decided != want {
		t.Errorf("%+v decided, want %+v: %s", got.Decided, want, said(got))
	}
}

// Of two targets of a chain, one permitted by a policy and the next by Baseline, the trace names the policy's permit, as the log row does.
func TestAPolicysPermitOfACNAMETargetIsNamedBeforeBaselines(t *testing.T) {
	b := baseline()
	b.dns["cnameValidation"], b.set.Whitelist = true, []string{"last.example"}
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.DNS["cnameValidation"], l.Set.Whitelist = true, []string{"first.example"} }))
	f := b.open(t)
	chain := func(wire []byte) []byte {
		return replyTo(t, wire, 0, opRR(t, "start.example. 300 IN CNAME first.example."), opRR(t, "first.example. 300 IN CNAME last.example."), opRR(t, "last.example. 300 IN A "+real))
	}
	got := tracesIn(t, f, kid, "start.example", RR_TYPE_A, chain, func(_ []byte, a netip.Addr) []string { return b.of[a.String()] })
	if want := (Decided{"p.kid", "permit", "first.example"}); got.Decided != want {
		t.Errorf("%+v decided, want %+v: %s", got.Decided, want, said(got))
	}
}

// Scenario (#6096): a layer with CNAME Validation off blocks no target, but what the user permits in it still lifts another layer's block.
func TestAUsersPermitOfACNAMETargetCountsWithoutCNAMEValidation(t *testing.T) {
	for _, c := range []struct {
		what string
		base func(b *layered)
		lock string
		want string
	}{
		{"whitelisted", func(b *layered) { b.set.Whitelist = []string{"tracker.example"} }, "", "tracker.example " + real},
		{"whitelisted and locked", func(b *layered) { b.set.Whitelist = []string{"tracker.example"} }, "tracker.example", "block"},
		{"allowed by a feed", func(b *layered) { feedRow(&b.set, "@@||tracker.example^") }, "", "block"},
		{"not mentioned", func(*layered) {}, "", "block"},
	} {
		b := baseline() // CNAME Validation is off in Baseline
		c.base(b)
		b.with(kid, layer("p.kid", []string{"tracker.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
		f := b.open(t)
		if c.lock != "" {
			f.SetUnlocks([]dnsbl.Unlock{{Domain: c.lock, Lock: true}})
		}
		if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != c.want {
			t.Errorf("%s in Baseline: %s, want %s", c.what, got, c.want)
		}
	}
}

// The reply's row names the policy that permits a CNAME target, whatever Baseline permits of the chain, before it or after it.
func TestTheReplyNamesThePolicyThatPermitsACNAMETarget(t *testing.T) {
	for _, whitelisted := range []string{"start.example", "first.example"} {
		b := baseline()
		b.dns["cnameValidation"], b.set.Whitelist = true, []string{whitelisted}
		b.with(kid, layer("p.kid", nil, func(l *Layer) { l.DNS["cnameValidation"], l.Set.Whitelist = true, []string{"last.example"} }))
		f := b.open(t)
		chain := func(wire []byte) []byte {
			return replyTo(t, wire, 0, opRR(t, "start.example. 300 IN CNAME first.example."), opRR(t, "first.example. 300 IN CNAME last.example."), opRR(t, "last.example. 300 IN A "+real))
		}
		got := tracesIn(t, f, kid, "start.example", RR_TYPE_A, chain, func(_ []byte, a netip.Addr) []string { return b.of[a.String()] })
		if want := (Decided{"p.kid", "permit", "last.example"}); got.Decided != want {
			t.Errorf("%s in Baseline: %+v decided, want %+v", whitelisted, got.Decided, want)
		}
		f.Resolve(qtypeWire(t, "start.example.", RR_TYPE_A), kid, chain, "UDP", "192.0.2.1", "em0")
		b.rowsMu.Lock()
		if !slices.ContainsFunc(b.rows, func(row string) bool { return strings.Contains(row, "p.kid") && strings.Contains(row, "last.example") }) {
			t.Errorf("%s in Baseline: no row names the policy: %q", whitelisted, b.rows)
		}
		b.rowsMu.Unlock()
	}
}

// An alert of a layer before the one that blocks stays beside the block, as the layer said it before.
func TestAnAlertBeforeTheBlockStays(t *testing.T) {
	const name = "xn--pple-43d.example" // a Cyrillic letter among Latin ones
	b := baseline(name)
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.DNS["idnMode"], l.DNS["idnBlockMalicious"] = "confusable", false }))
	f := b.open(t)
	if got := asks(t, f, kid, name, RR_TYPE_A); got != "block" {
		t.Errorf("%s, want a block", got)
	}
	b.rowsMu.Lock()
	defer b.rowsMu.Unlock()
	if !slices.ContainsFunc(b.rows, func(row string) bool {
		return strings.Contains(row, "Homoglyph_Alert") && strings.HasSuffix(row, ",p.kid")
	}) {
		t.Errorf("no alert of the policy in %q", b.rows)
	}
}
