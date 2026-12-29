package decider

import (
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// blockedOf is which of names the decider blocks with set, as Core writes and serves it.
func blockedOf(t *testing.T, set dnsbl.Set, names []string) (blocked []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	set.BuiltinLogFlag = "1"
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	for _, name := range names {
		if blockedBy(t, f, name) {
			blocked = append(blocked, name)
		} else if !forwards(t, f, name) {
			t.Errorf("%s is neither blocked nor resolved", name)
		}
	}
	return blocked
}

func rowsFeed(name, mode string, rows ...string) dnsbl.Feed {
	return dnsbl.Feed{Name: name, Group: "DNSBL_" + name, LogFlag: "1", Mode: mode, Rows: rows}
}

// Issue #5946: a hyphen at the edge of a label is refused in host names only. DNS answers such a name, so a list that has it applies to it.
func TestAListedNameWithAHyphenAtTheEdgeOfALabel(t *testing.T) {
	names := []string{"login-.shop.example", "-cdn.shop.example", "a.-b-.shop.example", "shop-.example"}
	var other []string // the names without their hyphens, which no list has
	for _, name := range names {
		other = append(other, strings.ReplaceAll(name, "-", ""))
	}
	var abp []string
	for _, name := range names {
		abp = append(abp, "||"+name+"^")
	}
	all := slices.Concat(names, other)
	parent := rowsFeed("Parent", "", "||shop.example^", "||shop-.example^")
	for _, c := range []struct {
		what string
		set  dnsbl.Set
		want []string
	}{
		{"plain rows", dnsbl.Set{Feeds: []dnsbl.Feed{rowsFeed("F", "", names...)}}, names},
		{"AdBlock rows", dnsbl.Set{Feeds: []dnsbl.Feed{rowsFeed("F", "", abp...)}}, names},
		{"a Permit feed", dnsbl.Set{Feeds: []dnsbl.Feed{parent, rowsFeed("P", "permit", names...)}}, other},
		{"a Custom Source on Permit", dnsbl.Set{Feeds: []dnsbl.Feed{parent, permitsOf(names...)}}, other},
	} {
		if got := blockedOf(t, c.set, all); !slices.Equal(got, c.want) {
			t.Errorf("%s: blocked %q, want %q", c.what, got, c.want)
		}
	}
}

// Issue #5947: /^(www\.)?name$/ names two names, and blocks both; every other form blocks what it did.
func TestABlockRegexWithAnOptionalWWW(t *testing.T) {
	const rule = `/^(www\.)?shop\.example$/`
	names := []string{"shop.example", "www.shop.example", "cdn.shop.example", "www.cdn.shop.example", "www.www.shop.example"}
	for _, c := range []struct {
		rows []string
		want []string
	}{
		{[]string{rule}, names[:2]},
		{[]string{rule + "$important"}, names[:2]},
		{[]string{`/^(WWW\.)?Shop\.Example$/`}, names[:2]},
		{[]string{`/^(www\.)?www\.shop\.example$/`}, []string{"www.shop.example", "www.www.shop.example"}},
		{[]string{`/^shop\.example$/`}, names[:1]},
		{[]string{`/^www\.shop\.example$/`}, names[1:2]},
		{[]string{`/^(.+\.)?shop\.example$/`}, names},
		{[]string{`/^(www\.)?(cdn\.)?shop\.example$/`}, names[:4]},
		{[]string{rule, `@@/^www\.shop\.example$/`}, names[:1]},
		{[]string{rule, `@@/^(www\.)?shop\.example$/`}, nil},
	} {
		if got := blockedOf(t, dnsbl.Set{Feeds: []dnsbl.Feed{rowsFeed("F", "", c.rows...)}}, names); !slices.Equal(got, c.want) {
			t.Errorf("%q: blocked %q, want %q", c.rows, got, c.want)
		}
	}
}

func TestTheTwoNamesOfAnOptionalWWWAreEntriesOfOneRule(t *testing.T) {
	build := func(line string) *buildResult {
		return bldMustBuild(t, []manifestFeed{bldFeed("r", "F", "G")}, newBuildConfig(), bldReader(line))
	}
	result := build(`/^(www\.)?shop\.example$/$important`)
	if got := slices.Sorted(maps.Keys(result.dataDB)); !slices.Equal(got, []string{"shop.example", "www.shop.example"}) || result.regexDB.len() != 0 {
		t.Fatalf("dataDB %q with %d regexes, want both names and no regex", got, result.regexDB.len())
	}
	if name, www := result.dataDB["shop.example"], result.dataDB["www.shop.example"]; !reflect.DeepEqual(name, www) || name.band != PRIO_FEED_BLOCK_IMPORTANT {
		t.Errorf("entries %+v and %+v, want two alike at the $important band", name, www)
	}
	// 253 characters is the longest name a query can hold: with www. in front it is over that, and gets no entry.
	longest := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 53), "example"}, ".")
	result = build(`/^(www\.)?` + strings.ReplaceAll(longest, ".", `\.`) + `$/`)
	if got := slices.Sorted(maps.Keys(result.dataDB)); !slices.Equal(got, []string{longest}) || len(result.rejects) != 0 {
		t.Errorf("dataDB %q, rejects %v; want the listed name alone", got, result.rejects)
	}
}
