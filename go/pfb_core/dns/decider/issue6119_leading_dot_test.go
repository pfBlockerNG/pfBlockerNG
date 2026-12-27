package decider

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Feature: a leading dot in a Custom Source means "and all its subdomains" (issue #6119)
//
// GIVEN a Custom Source in a group WHEN a name is looked up THEN as Permit a line allows its name and the www. of it alone, and with a leading
// dot all the names below too, as in the DNSBL Whitelist; AND as Deny a line blocks its name alone, and with a leading dot all the names below,
// whatever Wildcard Blocking and the TLD Exclusion List say, but never those of a name in the Public Suffix List. A downloaded feed is as it was.
func TestALeadingDotCoversTheSubdomains(t *testing.T) {
	for _, c := range []struct {
		line, mode, provenance string
		wildcard               bool
		excluded               string
		hit, missed            []string
	}{
		{"example.com", "permit", "user", true, "", []string{"example.com", "www.example.com"}, []string{"a.example.com", "com"}},
		{"www.example.com", "permit", "user", true, "", []string{"example.com", "www.example.com"}, []string{"a.example.com"}},
		{".example.com", "permit", "user", true, "", []string{"example.com", "www.example.com", "a.b.example.com"}, []string{"com", "xexample.com"}},
		{".xyz", "permit", "user", true, "", []string{"a.xyz", "a.b.xyz"}, []string{"a.com"}},
		{"example.com", "permit", "feed", true, "", []string{"example.com", "a.example.com"}, nil},
		{"example.com", "deny", "user", true, "", []string{"example.com"}, []string{"a.example.com", "www.example.com"}},
		{"example.com", "deny", "feed", true, "", []string{"example.com", "a.example.com"}, nil},
		{"0.0.0.0 example.com", "deny", "user", true, "", []string{"example.com"}, []string{"a.example.com"}},
		{"||example.com^", "deny", "user", false, "", []string{"example.com", "a.example.com"}, nil},
		{"example.com", "deny", "user", false, "", []string{"example.com"}, []string{"a.example.com"}},
		{"deep.example.com", "deny", "user", true, "", []string{"deep.example.com"}, []string{"a.deep.example.com"}},
		{".deep.example.com", "deny", "user", true, "", []string{"deep.example.com", "a.deep.example.com"}, []string{"example.com"}},
		{".example.com", "deny", "user", false, "", []string{"example.com", "a.example.com"}, []string{"com"}},
		{".example.com", "deny", "user", true, "example.com", []string{"example.com", "a.example.com"}, nil},
		{".co.uk", "deny", "user", true, "", []string{"co.uk"}, []string{"a.co.uk", "uk", "a.uk"}},
		{".github.io", "deny", "user", false, "", []string{"github.io"}, []string{"a.github.io"}},
		{".my.github.io", "deny", "user", false, "", []string{"my.github.io", "a.my.github.io"}, []string{"github.io"}},
		{".com", "deny", "user", false, "", []string{"com"}, []string{"a.com"}},
		{"||co.uk^", "deny", "user", false, "", []string{"co.uk", "a.co.uk"}, nil},
		{".co.uk", "permit", "user", true, "", []string{"co.uk", "a.co.uk"}, []string{"uk"}},
		{"||example.com^", "permit", "user", true, "", []string{"example.com", "a.example.com"}, []string{"com"}},
		{"@@||example.com^", "permit", "user", true, "", []string{"example.com", "a.example.com"}, []string{"com"}},
		{"||example.com^$badfilter", "permit", "user", true, "", nil, []string{"example.com"}},
		{"||example.com^", "permit", "feed", true, "", nil, []string{"example.com"}},
		{".lan", "deny", "user", false, "", []string{"lan", "a.lan", "a.b.lan"}, []string{"a.com"}},
	} {
		cfg := newBuildConfig()
		cfg.pslRules, cfg.pslWildcardEnabled = bldRules(t, bld2371PSL), c.wildcard
		if c.excluded != "" {
			cfg.tldWildcardExclusion = []string{c.excluded}
		}
		feed := bldFeed("feed.raw", "FEED", "GRP")
		feed.mode, feed.provenance = c.mode, c.provenance
		result := bldMustBuild(t, []manifestFeed{feed}, cfg, bldReader(c.line))
		is := func(name string) bool {
			if c.mode == "permit" {
				return whitelistCheckDomain(name, result.whiteDB)
			}
			_, zone := findZoneMatch(name, result.zoneDB, false)
			return zone != nil || result.dataDB[name] != nil
		}
		for _, name := range c.hit {
			if !is(name) {
				t.Errorf("%q as %s of a %s, Wildcard Blocking %t: %s is not covered", c.line, c.mode, c.provenance, c.wildcard, name)
			}
		}
		for _, name := range c.missed {
			if is(name) {
				t.Errorf("%q as %s of a %s, Wildcard Blocking %t: %s is covered", c.line, c.mode, c.provenance, c.wildcard, name)
			}
		}
		if len(result.rejects) != 0 {
			t.Errorf("%q as %s of a %s: rejects %v", c.line, c.mode, c.provenance, result.rejects)
		}
	}
}

// GIVEN a line without a name in it WHEN a Custom Source on Permit has it THEN it is counted as refused under the source, as another line is.
func TestARefusedLineOfAPermitSourceIsCountedUnderIt(t *testing.T) {
	result := bld2371Build(t, []string{".---", "ok.example.com"}, bld2371Options{mode: "permit", provenance: "user"})
	if got := bldRejectRow(result, "FEED", "GRP")["shape"]; got != 1 || len(result.whiteDB) != 1 {
		t.Errorf("refused %d, allows %v; want 1 and one", got, result.whiteDB)
	}
}

// GIVEN the leading dot on a public suffix WHEN Private Domains are not recognized THEN a private suffix is a domain as any other, AND a TLD of
// which the list has only a wildcard rule is still one of the list.
func TestALeadingDotFollowsThePublicSuffixList(t *testing.T) {
	covers := func(line, name string, private bool) bool {
		cfg := newBuildConfig()
		cfg.pslRules, cfg.pslWildcardEnabled, cfg.pslIncludePrivate = bldRules(t, bldAuthority([]string{"com", "*.ck"}, "github.io")), false, private
		feed := bldFeed("feed.raw", "FEED", "GRP")
		feed.provenance = "user"
		result := bldMustBuild(t, []manifestFeed{feed}, cfg, bldReader(line))
		_, zone := findZoneMatch(name, result.zoneDB, false)
		return zone != nil
	}
	for _, c := range []struct {
		line, name string
		private    bool
		want       bool
	}{{".github.io", "a.github.io", true, false}, {".github.io", "a.github.io", false, true}, {".ck", "a.ck", true, false}, {".foo.ck", "a.foo.ck", true, false},
		{".b.foo.ck", "a.b.foo.ck", true, true}, {".internal", "a.internal", true, true}} {
		if got := covers(c.line, c.name, c.private); got != c.want {
			t.Errorf("%s, Private Domains %t: covers %s = %t, want %t", c.line, c.private, c.name, got, c.want)
		}
	}
}

// GIVEN every setting that reads the Public Suffix List off WHEN a set with a Custom Source is built THEN the list is read for its dots.
func TestTheDotsOfACustomSourceNeedThePublicSuffixList(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(bldAuthority([]string{"com", "uk", "co.uk"})),
		Feeds: []dnsbl.Feed{{Name: "Mine", Group: "G", LogFlag: "1", Provenance: "user", Rows: []string{".co.uk", ".example.com"}}}}
	result, err := buildFromSet(set, &pfbSettings{pslIncludePrivate: true, pslFeedPrivatePolicy: "honor", pslFeedIcannPolicy: "honor"})
	if err != nil {
		t.Fatal(err)
	}
	if result.dataDB["co.uk"] == nil || result.zoneDB["co.uk"] != nil || result.zoneDB["example.com"] == nil {
		t.Errorf("exact %v, with subdomains %v; want co.uk exact and example.com with its subdomains", result.dataDB, result.zoneDB)
	}
}
