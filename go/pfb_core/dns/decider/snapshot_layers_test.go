package decider

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// layerOf is a policy's layer over feed rows of one group, with Core's default settings changed by edit.
func layerOf(id string, rows []string, edit func(dns, policy map[string]any)) Layer {
	dns, policy := coretest.Settings()
	if edit != nil {
		edit(dns, policy)
	}
	return Layer{ID: id, DNS: dns, Policy: policy, Set: dnsbl.Set{BuiltinLogFlag: "3", PSL: smallSet().PSL,
		Feeds: []dnsbl.Feed{{Name: "Kids", Group: "DNSBL_Kids", LogFlag: "1", Rows: rows}}}}
}

// decides is what s alone answers for name: whether it is blocked, and by which feed.
func decides(s *snapshot, name string) (blocked bool, feed, log string) {
	set := newModuleSettings("")
	if t := s.tldAllowBuilt; t != nil {
		set.tldAllow, set.tldAllowList = t.On, t.TLDs
	}
	m, c := &pfbUnbound{regexRuntime: newRegexRuntime()}, *s
	c.settings = &set
	d := evaluateDomain(name, name, getTldFromName(name), false, m.evaluateCfg(&c), c.containers())
	return d.isFound && !d.inWhitelist, d.feed, d.logType
}

// Issue #1621: the snapshot file holds, beside Baseline's tables, one layer for each Group Policy, with its own groups, rules and features.
//
// GIVEN Baseline, a policy of its own feed rows and rules, one that bypasses all and one that only turns a feature on
// WHEN the file is written and read, THEN each layer decides by its own content alone, and Baseline's is what it is without them.
func TestTheSnapshotFileHoldsALayerForEachPolicy(t *testing.T) {
	dns, policy := coretest.Settings()
	kids := layerOf("p.kids", []string{"ads.example", "games.example", "cdn7.example"}, func(dns, policy map[string]any) {
		dns["tldWildcard"] = true
		dns["noAaaa"], dns["noAaaaList"] = true, []any{map[string]any{"domain": "v4.example"}, map[string]any{"domain": ".v4all.example"}}
	})
	kids.permits("games.example", ".school.example")
	kids.Set.SafeSearch = []dnsbl.SafeSearch{{Host: "search.example", A: "192.0.2.1"}}
	kids.denies("one.example", ".all.example", "x.school.example")
	kids.own("TLDs", "tlds", "", "xyz")
	kids.own("Patterns", "regex", "", `000001 ^beacon\.`)
	kids.own("CDN", "regex", "permit", `000001 ^cdn[0-9]\.example$ # the CDN`, `000002 (`)
	only := layerOf("p.tld", nil, func(_, policy map[string]any) {
		policy["tldAllow"], policy["tldAllowGtld"] = true, []any{map[string]any{"tld": "com"}}
	})
	dir := t.TempDir()
	with, without := filepath.Join(dir, "with"), filepath.Join(dir, "without")
	if _, err := WriteSnapshot(with, smallSet(), dns, policy, Policies{[]byte(`{"a":1}`), []Layer{kids, {ID: "p.guests", Bypass: true}, only}}); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteSnapshot(without, smallSet(), dns, policy); err != nil {
		t.Fatal(err)
	}
	s, err := loadSnapshotFile(with)
	if err != nil {
		t.Fatal(err)
	}
	base, err := loadSnapshotFile(without)
	if err != nil {
		t.Fatal(err)
	}
	if diffs := snapshotFileDiffs(s, base); diffs != nil || base.layers != nil {
		t.Errorf("Baseline is another with the layers: %v", diffs)
	}
	if got, want := slices.Sorted(maps.Keys(s.layers)), []string{"p.guests", "p.kids", "p.tld"}; !slices.Equal(got, want) {
		t.Fatalf("layers %v, want %v", got, want)
	}
	if string(s.clients) != `{"a":1}` || base.clients != nil {
		t.Errorf("who the policies apply to: %s, without any %s", s.clients, base.clients)
	}
	if s.layers["p.guests"] != nil {
		t.Error("the policy that bypasses all has tables")
	}

	layer := s.layers["p.kids"]
	for _, c := range []struct {
		name, feed, log string // feed "": not blocked
	}{
		{"ads.example", "Kids", "1"}, {"sub.ads.example", "Kids", "1"}, // TLD Wildcard
		{"games.example", "", ""}, {"x.school.example", "", ""}, // a permit beats the feed and a deny rule
		{"one.example", "Denies", "3"}, {"sub.one.example", "", ""}, // a name alone, also with TLD Wildcard on
		{"all.example", "Denies", "3"}, {"a.b.all.example", "Denies", "3"}, {"any.xyz", "TLDs", "3"},
		{"beacon.example", "Patterns#regex_1", "3"}, {"cdn7.example", "", ""},
		{"zone.example", "", ""}, // Baseline's
	} {
		blocked, feed, log := decides(layer, c.name)
		if blocked != (c.feed != "") || blocked && (feed != c.feed || log != c.log) {
			t.Errorf("%s: blocked %t by %s with %s, want %q with %q", c.name, blocked, feed, log, c.feed, c.log)
		}
	}
	if want := map[string]bool{"v4.example": false, "v4all.example": true}; !maps.Equal(layer.noAAAADB, want) {
		t.Errorf("noAAAA %v, want %v", layer.noAAAADB, want)
	}
	if layer.safeSearchDB["search.example"].a != "192.0.2.1" {
		t.Errorf("SafeSearch %v", layer.safeSearchDB)
	}
	if blocked, _, _ := decides(s.layers["p.tld"], "a.org"); !blocked {
		t.Error("TLD Allow of com lets a.org through")
	}
	if blocked, _, _ := decides(s, "ads.example"); !blocked {
		t.Error("Baseline lost its feed")
	}
}

// A policy's own rules decide before its feeds without any other rule that has the precedence: no feed here has an exception row.
func TestAPolicysOwnRulesComeBeforeItsFeeds(t *testing.T) {
	permit, deny := layerOf("p.permit", []string{"cdn7.example", "ads.example"}, nil), layerOf("p.deny", []string{"x.bad.example"}, nil)
	permit.own("Patterns", "regex", "permit", `000001 ^cdn[0-9]\.example$`)
	deny.denies(".bad.example")
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if _, err := WriteSnapshot(path, smallSet(), dns, policy, Policies{Layers: []Layer{permit, deny}}); err != nil {
		t.Fatal(err)
	}
	s, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if blocked, feed, _ := decides(s.layers["p.permit"], "cdn7.example"); blocked {
		t.Errorf("a domain the policy permits is blocked by %s", feed)
	}
	if blocked, _, _ := decides(s.layers["p.permit"], "ads.example"); !blocked {
		t.Error("a domain of the policy's feed is not blocked")
	}
	if blocked, feed, _ := decides(s.layers["p.deny"], "x.bad.example"); !blocked || feed != "Denies" {
		t.Errorf("a denied domain is blocked %t by %q, want by the policy's own source", blocked, feed)
	}
}

// The layers count against the box's RAM with Baseline, and a build refused for it, or for a layer that does not build, leaves the file.
func TestALayerThatCannotBeBuiltLeavesTheFile(t *testing.T) {
	path := writtenSnapshot(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dns, policy := coretest.Settings()
	many := make([]string, 20_000)
	for i := range many {
		many[i] = "h" + strings.Repeat("a", i%40) + ".example"
	}
	real := snapshotTotalRAM
	snapshotTotalRAM = func() (uint64, bool) {
		return RELOAD_RAM_HEADROOM_BYTES + 2*2*uint64(len(many))*RELOAD_BYTES_PER_ENTRY, true // room for two layers, not with Baseline
	}
	t.Cleanup(func() { snapshotTotalRAM = real })
	one := layerOf("p.one", many, nil)
	if _, err := WriteSnapshot(path, smallSet(), dns, policy, Policies{Layers: []Layer{one}}); err != nil {
		t.Fatalf("before-state: one layer does not fit: %v", err)
	}
	if before, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteSnapshot(path, smallSet(), dns, policy, Policies{Layers: []Layer{one, layerOf("p.two", many, nil), layerOf("p.three", many, nil)}}); err == nil || !strings.Contains(err.Error(), "RAM") {
		t.Errorf("three layers that do not fit: %v", err)
	}
	broken := layerOf("p.broken", nil, func(dns, _ map[string]any) { delete(dns, "idnMode") })
	if _, err := WriteSnapshot(path, smallSet(), dns, policy, Policies{Layers: []Layer{broken}}); err == nil || !strings.Contains(err.Error(), "p.broken") {
		t.Errorf("a layer whose settings do not read: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a refused build changed the file")
	}
}

// Every rule of a policy counts against the box's RAM, those of its Custom Sources too.
func TestAPolicysOwnRulesCountAgainstTheRAM(t *testing.T) {
	real := snapshotTotalRAM
	snapshotTotalRAM = func() (uint64, bool) { return regexGateRAM, true }
	t.Cleanup(func() { snapshotTotalRAM = real })
	dns, policy := coretest.Settings()
	patterns, domains := make([]string, 2000), make([]string, regexGateRAM/RELOAD_BYTES_PER_ENTRY)
	for i := range patterns {
		patterns[i] = fmt.Sprintf(`%06d ^\pL{8}%d$ # one of many`, i, i)
	}
	for i := range domains {
		domains[i] = "bad.example"
	}
	permit, deny := layerOf("p.permit", nil, nil), layerOf("p.deny", nil, nil)
	permit.own("Patterns", "regex", "permit", patterns...)
	deny.denies(domains...)
	for _, l := range []Layer{permit, deny} {
		_, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), smallSet(), dns, policy, Policies{Layers: []Layer{l}})
		if err == nil || !strings.Contains(err.Error(), "RAM-constrained") {
			t.Errorf("%s: %v, want a refusal for the RAM", l.ID, err)
		}
	}
}
