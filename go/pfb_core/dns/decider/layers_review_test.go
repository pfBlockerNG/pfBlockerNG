package decider

import (
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// rowsOf is the log rows that one query of client writes.
func rowsOf(t *testing.T, b *layered, f *Frontend, client, name string, qtype uint16) []string {
	t.Helper()
	b.rowsMu.Lock()
	b.rows = nil
	b.rowsMu.Unlock()
	asks(t, f, client, name, qtype)
	b.rowsMu.Lock()
	defer b.rowsMu.Unlock()
	return slices.Clone(b.rows)
}

// Scenario (#1617): an administrator locks a name. A policy before the one that blocks its alias permits the alias: the lock still
// blocks the name asked, as it does within one layer.
func TestALockOfTheNameAskedBeatsAnEarlierPolicysPermitOfItsAlias(t *testing.T) {
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.alias", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; l.Set.Whitelist = []string{"tracker.example"} }))
	f := b.open(t)
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "tracker.example "+real {
		t.Fatalf("before the lock: %s", got)
	}
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "shop.example", Lock: true}})
	for _, round := range []string{"", " again"} {
		if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "block" {
			t.Errorf("locked shop.example%s: %s, want block", round, got)
		}
	}
}

// Scenario (#1617): a regex of a TOP1M-filtered feed lists one TOP1M name. A policy with TOP1M off blocks it as a regex does: DS gets
// the block too, whether or not TOP1M is in the build.
func TestASparedTOP1MRegexEntryStaysARegexEntry(t *testing.T) {
	for _, top1m := range []bool{false, true} {
		b := baseline(`/^popular\.example$/`)
		b.set.Feeds[0].Top1m, b.set.Top1mEnabled, b.set.Top1m = top1m, top1m, []string{"popular.example"}
		f := b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Off = FeatureTop1m })).open(t)
		if got := asks(t, f, kid, "popular.example", RR_TYPE_A); got != "block" {
			t.Errorf("TOP1M in the build %t: A: %s, want block", top1m, got)
		}
		if rows := rowsOf(t, b, f, kid, "popular.example", RR_TYPE_DS); len(rows) != 1 || strings.HasPrefix(rows[0], "DNS-reply") {
			t.Errorf("TOP1M in the build %t: DS rows %q, want the block a regex gets", top1m, rows)
		}
	}
}

// Scenario (#1617, #4294): two feeds list one TOP1M name with different answers, the first one filtered by TOP1M. A policy with TOP1M
// off answers as the build does without TOP1M: by the first feed.
func TestTOP1MOffAnswersByTheFirstFeedOfAName(t *testing.T) {
	for _, top1m := range []bool{false, true} {
		first, second := feedOf("First", "popular.example"), feedOf("Second", "popular.example")
		first.LogFlag, first.Top1m = "3", top1m
		b := baseline()
		b.set.Feeds = []dnsbl.Feed{first, second}
		b.set.Top1mEnabled, b.set.Top1m = top1m, []string{"popular.example"}
		f := b.with(kid, layer("p.kid", nil, func(l *Layer) { l.Off = FeatureTop1m })).open(t)
		if got := asks(t, f, kid, "popular.example", RR_TYPE_A); got != "nxdomain" {
			t.Errorf("TOP1M in the build %t: %s, want nxdomain, the first feed's", top1m, got)
		}
	}
}

// Scenario (#1617): a policy permits an alias, and a later Bypass all policy bypasses the client. The reply row names the bypass.
func TestTheRowOfABypassAfterAnAliasPermitNamesTheBypass(t *testing.T) {
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.alias", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; l.Set.Whitelist = []string{"tracker.example"} }))
	b.with(kid, Layer{ID: "p.bypass", Bypass: true})
	f := b.open(t)
	if rows := rowsOf(t, b, f, kid, "shop.example", RR_TYPE_A); len(rows) != 1 || !strings.HasSuffix(rows[0], ",p.bypass,bypass,") {
		t.Errorf("reply rows %q, want one that ends in p.bypass,bypass,", rows)
	}
}

// Scenario (#1617): a policy's No AAAA entry covers a subtree. The reply row names the entry, as a Permit's row does.
func TestTheNoAAAARowNamesTheEntry(t *testing.T) {
	b := baseline()
	b.with(kid, layer("p.kid", nil, func(l *Layer) { l.DNS["noAaaa"], l.DNS["noAaaaList"] = true, listOf("domain", ".v4all.example") }))
	f := b.open(t)
	if rows := rowsOf(t, b, f, kid, "sub.v4all.example", RR_TYPE_AAAA); len(rows) != 1 || !strings.HasSuffix(rows[0], ",p.kid,noaaaa,.v4all.example") {
		t.Errorf("reply rows %q, want one that ends in p.kid,noaaaa,.v4all.example", rows)
	}
}

// Scenario (#4299): the steps of a client that a Bypass all policy bypasses end with that policy, after the ones before it.
func TestTheStepsEndWithTheBypassAll(t *testing.T) {
	b := baseline("ads.example")
	b.with(kid, layer("p.first", nil, nil)).with(kid, Layer{ID: "p.bypass", Bypass: true})
	b.with(parent, Layer{ID: "p.lead", Bypass: true})
	m := b.open(t).module
	for client, want := range map[string][]string{kid: {"p.first:", "p.bypass:bypass"}, parent: {"p.lead:bypass"}} {
		qstate := newModuleQstate(queryInfo{"ads.example.", RR_TYPE_A, RR_CLASS_IN}, client, 0, dnswire.RD, "UDP", "192.0.2.1", "em0")
		qstate.snap = m.snapshot.Load()
		layers, _ := m.layersOf(qstate.snap, qstate)
		q := &layerQuery{qstate: qstate, event: MODULE_EVENT_NEW, qType: RR_TYPE_A, name: "ads.example", client: client}
		var said []string
		for _, v := range m.steps(q, layers) {
			said = append(said, v.policyID+":"+v.action)
		}
		if !slices.Equal(said, want) {
			t.Errorf("%s: steps %q, want %q", client, said, want)
		}
	}
}

// Scenario (#1617): the DNSBL status counts the entries the policies serve too, and the regular expressions they block by (#5667).
func TestTheDNSBLStatusCountsThePolicies(t *testing.T) {
	b := baseline()
	b.set.Feeds = nil
	b.with(kid, layer("p.kid", []string{`/^feed[0-9]\.example$/`}, func(l *Layer) {
		l.Deny, l.PermitRegex = []string{"one.example"}, []string{`^cdn[0-9]\.example$`}
		l.Policy["regex"], l.Policy["regexList"] = true, []any{map[string]any{"pattern": `^ads[0-9]\.example$`}}
	}))
	f := b.open(t)
	// Regex counts what a policy blocks by, of its feeds and of its own list (issue #5667), and not what it permits by
	if s := f.DNSBL(); s.Entries != 1 || s.Regex != 2 {
		t.Errorf("entries %d, regular expressions %d, want 1 and 2", s.Entries, s.Regex)
	}
}

// Scenario (#5667): Baseline and two policies use one group with a custom list, and both policies two groups with the same pattern. Each
// group's pattern counts once, however many policies use the group, and so does one that both policies have in their own lists.
func TestTheStatusCountsAGroupsRegexOnce(t *testing.T) {
	rx := func(group, provenance string) dnsbl.Feed {
		return dnsbl.Feed{Name: group, Group: "DNSBL_" + group, LogFlag: "1", Provenance: provenance, Rows: []string{`/^same[0-9]\.example$/`}}
	}
	b := baseline()
	b.set.Feeds = []dnsbl.Feed{rx("Shared", "user")}
	for _, client := range []string{kid, "192.0.2.11"} {
		b.with(client, layer("p."+client, nil, func(l *Layer) {
			l.Set.Feeds = []dnsbl.Feed{rx("Shared", "user"), rx("One", ""), rx("Two", "")}
			l.Policy["regex"], l.Policy["regexList"] = true, []any{map[string]any{"pattern": `^ads[0-9]\.example$`}}
		}))
	}
	if s := b.open(t).DNSBL(); s.Regex != 4 {
		t.Errorf("%d regular expressions, want 4: of Shared, One, Two and the policies' own lists", s.Regex)
	}
}

// Scenario (#1617): a timed disable ends while a reload is built. Once the reload is served, Baseline and the policies block again.
func TestADisableThatEndsDuringAReloadStaysEnded(t *testing.T) {
	b := baseline("ads.example")
	b.dns["control"] = true
	b.with(kid, layer("p.kid", []string{"games.example"}, nil))
	f := b.open(t)
	m := f.module
	timers := &ctlTimers{}
	m.afterFunc = timers.afterFunc
	if ok, text, err := f.Control("disable", "60"); !ok || err != nil {
		t.Fatalf("disable 60: %s %v", text, err)
	}
	o := &m.overlay
	o.mu.Lock()
	next := m.compose(o, true)
	timers.fire(t, 0)
	m.rebuildAndSwap(func() (*snapshot, error) { return next, nil })
	o.mu.Unlock()
	if games, ads := asks(t, f, kid, "games.example", RR_TYPE_A), asks(t, f, kid, "ads.example", RR_TYPE_A); games != "block" || ads != "block" {
		t.Errorf("after the disable ended: the policy's %s, Baseline's %s, want block both", games, ads)
	}
}
