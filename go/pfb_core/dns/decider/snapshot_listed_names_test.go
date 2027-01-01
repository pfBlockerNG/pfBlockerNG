// What Core decides with the listed names of a snapshot that it loaded (issues #6776 and #6819).
package decider

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// listedSet lists a name in each of the tables that the lists fill.
func listedSet() dnsbl.Set {
	set := smallSet()
	set.Top1m = []string{"popular.example", "spared.example", "www.host.example"}
	set.Feeds = []dnsbl.Feed{
		{Name: "Ads", Group: "DNSBL_G", LogFlag: "1", Rows: []string{"exact.example", "||wild.example^", "@@||allowed.wild.example^"}},
		{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true, Rows: []string{"||popular.example^", "spared.example", "||host.example^"}},
	}
	return set
}

func loadedFrom(t *testing.T, set dnsbl.Set, policies ...Policies) *snapshot {
	t.Helper()
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if _, err := WriteSnapshot(path, set, dns, policy, policies...); err != nil {
		t.Fatal(err)
	}
	s, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestALoadedSnapshotCountsItsListedNames(t *testing.T) {
	layer := layerOf("p.one", nil, nil)
	layer.Set = listedSet()
	s := loadedFrom(t, listedSet(), Policies{Layers: []Layer{layer}})
	for _, part := range []*snapshot{s, s.layers["p.one"]} {
		if data, zone, spared, white, top1m := part.listed.counts(); data != 1 || zone != 3 || spared != 1 || white != 1 || top1m != 3 {
			t.Errorf("%d exact, %d wildcard, %d spared, %d allowed and %d TOP1M names", data, zone, spared, white, top1m)
		}
	}
}

// The names decide, and a rule is reported by the listed name.
func TestALoadedSnapshotDecidesByItsListedNames(t *testing.T) {
	m := &pfbUnbound{}
	s := loadedFrom(t, listedSet())
	s.settings = &pfbSettings{}
	for _, c := range []struct {
		name, by string // by "": not blocked
		top1mOff bool
		allowed  bool
	}{
		{name: "exact.example", by: "exact.example"}, {name: "sub.exact.example"}, {name: "other.example"},
		{name: "wild.example", by: "wild.example"}, {name: "a.b.wild.example", by: "wild.example"},
		{name: "x.allowed.wild.example", by: "wild.example", allowed: true},
		{name: "popular.example"}, {name: "www.popular.example"}, {name: "a.popular.example", by: "popular.example"},
		{name: "popular.example", top1mOff: true, by: "popular.example"},
		{name: "www.host.example"}, {name: "host.example", by: "host.example"},
		{name: "spared.example"}, {name: "spared.example", top1mOff: true, by: "spared.example"},
	} {
		cfg := m.evaluateCfg(s)
		cfg.top1mOff = c.top1mOff
		d := evaluateDomain(c.name, c.name, "example", false, cfg, s.containers())
		if d.isFound != (c.by != "") || d.bEval != c.by || d.inWhitelist != c.allowed {
			t.Errorf("%+v: blocked %t by %q, allowed %t", c, d.isFound, d.bEval, d.inWhitelist)
		}
	}
}

// A temporary unlock is a name that Core adds while it runs, over the listed allows: both count, and it ends without a trace.
func TestAnUnlockWorksOverListedNames(t *testing.T) {
	set := listedSet()
	set.Feeds = append(set.Feeds, dnsbl.Feed{Name: "Both", Group: "DNSBL_Both", LogFlag: "1", Rows: []string{"@@||both.example^", "||both.example^$important"}})
	base := loadedFrom(t, set)
	m := &pfbUnbound{}
	m.retired.Store(true) // it has no databases to open
	o := &overlay{base: base, set: &pfbSettings{}, tables: newSnapshot()}
	allowed := func(name string) (bool, string) {
		s := m.compose(o, false)
		d := evaluateDomain(name, name, "example", false, m.evaluateCfg(s), s.containers())
		return d.inWhitelist, fmt.Sprint(d.allow)
	}
	before := map[string]string{}
	for _, name := range []string{"exact.example", "x.allowed.wild.example"} {
		_, before[name] = allowed(name)
	}
	unlocked := []string{"exact.example", "both.example"} // the second has a listed allow too, which is weaker than its block
	for _, name := range unlocked {
		if ok, _ := allowed(name); ok {
			t.Fatalf("%s: allowed before the unlock", name)
		}
	}
	o.unlocks = []dnsbl.Unlock{{Domain: "exact.example"}, {Domain: "both.example"}}
	for _, name := range unlocked {
		if ok, _ := allowed(name); !ok {
			t.Errorf("%s: blocked in spite of the unlock", name)
		}
	}
	if ok, _ := allowed("x.allowed.wild.example"); !ok {
		t.Error("the unlock of another name hides a listed exception")
	}
	o.unlocks = nil
	after := map[string]string{}
	for name := range before {
		_, after[name] = allowed(name)
	}
	if !maps.Equal(before, after) {
		t.Errorf("after the unlock ended %v, before it %v", after, before)
	}
}

// The Groups whose rows a loaded snapshot counts are known from its tables: of exact and wildcard rows, and of the rule that blocks
// below a wildcard TOP1M lists.
func TestALoadedSnapshotNamesTheGroupsItCountsInto(t *testing.T) {
	set := listedSet()
	set.Feeds = []dnsbl.Feed{
		{Name: "Exact", Group: "DNSBL_Exact", LogFlag: "1", Rows: []string{"exact.example"}},
		{Name: "Wild", Group: "DNSBL_Wild", LogFlag: "1", Rows: []string{"||wild.example^"}},
		{Name: "Top", Group: "DNSBL_Top", LogFlag: "1", Top1m: true, Rows: []string{"||popular.example^"}},
		{Name: "Below", Group: "DNSBL_Below", LogFlag: "1", Rows: []string{"||popular.example^"}},
	}
	var groups []string
	for _, owner := range missingEpochOwners(nil, loadedFrom(t, set)) {
		groups = append(groups, owner[0])
	}
	if want := []string{"DNSBL_Below", "DNSBL_Exact", "DNSBL_Top", "DNSBL_Wild"}; !slices.Equal(groups, want) {
		t.Errorf("the Groups without an epoch are %q, want %q", groups, want)
	}
}
