// A snapshot that Core loads holds the hashes of the listed names, not the names (issue #6776).
package decider

import (
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// stringsIn adds every string that v reaches to found.
func stringsIn(v reflect.Value, found map[string]bool, seen map[any]bool) {
	switch v.Kind() {
	case reflect.String:
		found[v.String()] = true
	case reflect.Pointer, reflect.Map:
		if key := [2]any{v.Pointer(), v.Type()}; v.IsNil() || seen[key] {
			return
		} else {
			seen[key] = true
		}
		if v.Kind() == reflect.Pointer {
			stringsIn(v.Elem(), found, seen)
			return
		}
		for it := v.MapRange(); it.Next(); {
			stringsIn(it.Key(), found, seen)
			stringsIn(it.Value(), found, seen)
		}
	case reflect.Interface:
		if !v.IsNil() {
			stringsIn(v.Elem(), found, seen)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			stringsIn(v.Index(i), found, seen)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			stringsIn(v.Field(i), found, seen)
		}
	}
}

// hashedSet lists a name in each of the tables that hold hashes, and a SafeSearch host, which stays by name.
func hashedSet() dnsbl.Set {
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

func TestALoadedSnapshotHoldsNoListedName(t *testing.T) {
	layer := layerOf("p.one", nil, nil)
	layer.Set = hashedSet()
	for i, name := range layer.Set.Top1m {
		layer.Set.Top1m[i] = "layer-" + name
	}
	for _, f := range layer.Set.Feeds {
		for i, row := range f.Rows {
			at := strings.LastIndex(row, "|") + 1
			f.Rows[i] = row[:at] + "layer-" + row[at:]
		}
	}
	s := loadedFrom(t, hashedSet(), Policies{Layers: []Layer{layer}})
	for _, part := range []*snapshot{s, s.layers["p.one"]} {
		if data, zone, spared, white, _ := part.hashes.counts(); data == 0 || zone == 0 || spared == 0 || white == 0 {
			t.Fatalf("%d exact, %d wildcard, %d spared, %d allowed names, want some of each", data, zone, spared, white)
		}
	}
	found := map[string]bool{}
	stringsIn(reflect.ValueOf(s), found, map[any]bool{})
	if !found["www.google.com"] || !found["DNSBL_G"] {
		t.Fatal("the SafeSearch host or a group is not found, so this test does not see what the snapshot holds")
	}
	for _, name := range []string{"exact.example", "wild.example", "allowed.wild.example", "popular.example", "spared.example", "www.host.example",
		"host.example"} {
		for _, name := range []string{name, "layer-" + name} {
			if found[name] {
				t.Errorf("the loaded snapshot holds the name %s", name)
			}
		}
	}
}

// What the hashes decide, and the name a rule is reported by, is what the names decided.
func TestALoadedSnapshotDecidesByItsHashes(t *testing.T) {
	m := &pfbUnbound{}
	s := loadedFrom(t, hashedSet())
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

// A temporary unlock is a name that Core adds while it runs, over the hashed allows: both count, and it ends without a trace.
func TestAnUnlockWorksOverHashedNames(t *testing.T) {
	set := hashedSet()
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

// The Groups whose rows a loaded snapshot counts are known without the names: of exact and wildcard rows, and of the rule that blocks
// below a wildcard TOP1M lists.
func TestALoadedSnapshotNamesTheGroupsItCountsInto(t *testing.T) {
	set := hashedSet()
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
