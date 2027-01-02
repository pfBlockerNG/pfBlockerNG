package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestSuffixAnchoredRegexIndexedByDomain(t *testing.T) {
	cases := []struct {
		name       string
		pattern    string
		wantAnchor string
		match      []string
		noMatch    []string
		skipped    []string
	}{
		{
			name:       "subdomain regex anchored to multi-label suffix",
			pattern:    `(?is)^[a-z0-9-]+\.ads\.example\.com$`,
			wantAnchor: "ads.example.com",
			match:      []string{"x1.ads.example.com", "a-b.ads.example.com"},
			noMatch:    []string{"ads.example.com", "notads.example.com", "ads.example.com.evil.org"},
			skipped:    []string{"unrelated.org", "notads.example.com", "ads.example.com.evil.org"},
		},
		{
			name:       "exact or subdomain prefix with numeric label",
			pattern:    `(?is)(?:^|\.)track\d+\.example\.com$`,
			wantAnchor: "example.com",
			match:      []string{"track1.example.com", "sub.track42.example.com"},
			noMatch:    []string{"example.com", "notexample.com", "track1.example.com.net"},
			skipped:    []string{"unrelated.org", "notexample.com", "track1.example.com.net"},
		},
		{
			name:       "non-capturing exact-or-subdomain boundary",
			pattern:    `(?is)(?:^|\.)example\.com$`,
			wantAnchor: "example.com",
			match:      []string{"example.com", "sub.example.com", "a.b.example.com"},
			noMatch:    []string{"notexample.com", "example.com.org"},
			skipped:    []string{"unrelated.org", "notexample.com", "example.com.org"},
		},
		{
			name:       "capturing exact-or-subdomain boundary",
			pattern:    `(?is)(^|\.)example\.com$`,
			wantAnchor: "example.com",
			match:      []string{"example.com", "sub.example.com"},
			noMatch:    []string{"notexample.com"},
			skipped:    []string{"unrelated.org", "notexample.com"},
		},
		{
			name:       "exact domain anchored with caret and dollar",
			pattern:    `(?is)^example\.com$`,
			wantAnchor: "example.com",
			match:      []string{"example.com"},
			noMatch:    []string{"sub.example.com", "notexample.com"},
			skipped:    []string{"unrelated.org", "notexample.com"},
		},
		{
			name:       "exact domain anchored with \\A and \\z",
			pattern:    `(?is)\Aexample\.com\z`,
			wantAnchor: "example.com",
			match:      []string{"example.com"},
			noMatch:    []string{"sub.example.com", "notexample.com"},
			skipped:    []string{"unrelated.org", "notexample.com"},
		},
		{
			name:       "case-insensitive mixed-case suffix normalizes to lowercase",
			pattern:    `(?i)^[a-z]+\.MIXED\.Example\.COM$`,
			wantAnchor: "mixed.example.com",
			match:      []string{"sub.mixed.example.com"},
			noMatch:    []string{"mixed.example.com", "notmixed.example.com"},
			skipped:    []string{"unrelated.org", "notmixed.example.com"},
		},
		{
			name:       "alternation boundary with wildcard before dot",
			pattern:    `(?is)(?:^|.*\.)cdn\.example\.org\z`,
			wantAnchor: "cdn.example.org",
			match:      []string{"cdn.example.org", "edge1.cdn.example.org"},
			noMatch:    []string{"notcdn.example.org"},
			skipped:    []string{"unrelated.org", "notcdn.example.org"},
		},
		{
			name:       "prefix alternation before literal suffix",
			pattern:    `(?is)(?:a|b)\.example\.net$`,
			wantAnchor: "example.net",
			match:      []string{"a.example.net", "b.example.net"},
			noMatch:    []string{"c.example.net", "a.notexample.net"},
			skipped:    []string{"unrelated.org", "a.notexample.net"},
		},
		{
			name:       "partial leading label without boundary indexes under dot-bounded suffix",
			pattern:    `(?is)foo\.example\.com$`,
			wantAnchor: "example.com",
			match:      []string{"foo.example.com", "barfoo.example.com", "sub.foo.example.com"},
			noMatch:    []string{"notexample.com", "example.com"},
			skipped:    []string{"unrelated.org", "notexample.com"},
		},
		{
			name:       "grouped literal suffix",
			pattern:    `(?is)^[a-z]+(\.grouped\.example\.org)$`,
			wantAnchor: "grouped.example.org",
			match:      []string{"sub.grouped.example.org"},
			noMatch:    []string{"grouped.example.org", "notgrouped.example.org"},
			skipped:    []string{"unrelated.org", "notgrouped.example.org"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := &regexDB{}
			re := regexp.MustCompile(tc.pattern)
			db.set("r", &regexEntry{re: re, band: PRIO_FEED_BLOCK})

			if got := db.domains[tc.wantAnchor]; !slices.Equal(got, []string{"r"}) {
				t.Fatalf("db.domains[%q] = %v, want [r] (domains=%v unindexed=%v)", tc.wantAnchor, got, db.domains, db.unindexed)
			}
			if len(db.unindexed) != 0 {
				t.Fatalf("db.unindexed = %v, want empty", db.unindexed)
			}

			rt := newRegexRuntime()
			for _, q := range tc.match {
				scan := newRegexScan(rt, "DNSBL_Regex", false)
				name, rule := firstRegexMatch(db, q, &scan)
				if name != "r" || rule == nil {
					t.Errorf("firstRegexMatch(%q) = (%q, %v), want match", q, name, rule)
				}
			}
			for _, q := range tc.noMatch {
				scan := newRegexScan(rt, "DNSBL_Regex", false)
				name, rule := firstRegexMatch(db, q, &scan)
				if name != "" || rule != nil {
					t.Errorf("firstRegexMatch(%q) = (%q, %v), want no match", q, name, rule)
				}
			}
			for _, q := range tc.skipped {
				if cands := regexCandidates(db, q); len(cands) != 0 {
					t.Errorf("regexCandidates(%q) = %v, want empty (skipped)", q, cands)
				}
				scan := newRegexScan(rt, "DNSBL_Regex", false)
				firstRegexMatch(db, q, &scan)
				if scan.rules != 0 {
					t.Errorf("firstRegexMatch(%q) evaluated %d rules, want 0 (skipped)", q, scan.rules)
				}
			}
		})
	}
}

func TestHostileRegexesRemainUnindexedAndPreserveExactMatches(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		match   []string
		noMatch []string
	}{
		{
			name:    "top-level alternation escaping suffix",
			pattern: `(?is)a|b\.example\.com$`,
			match:   []string{"alpha.other.org", "b.example.com"},
			noMatch: []string{"z.other.org"},
		},
		{
			name:    "non-dot boundary before multi-label domain",
			pattern: `(?is)fooexample\.com$`,
			match:   []string{"fooexample.com", "barfooexample.com"},
			noMatch: []string{"example.com", "unrelated.org"},
		},
		{
			name:    "bare domain suffix without dot or start anchor",
			pattern: `(?is)example\.com$`,
			match:   []string{"example.com", "notexample.com"},
			noMatch: []string{"example.com.org"},
		},
		{
			name:    "unanchored literal domain suffix",
			pattern: `(?is)\.example\.com`,
			match:   []string{"a.example.com", "a.example.com.evil.org"},
			noMatch: []string{"unrelated.org"},
		},
		{
			name:    "optional quantified suffix",
			pattern: `(?is)(\.example\.com)?$`,
			match:   []string{"unrelated.org", "a.example.com"},
		},
		{
			name:    "quantified final character in suffix",
			pattern: `(?is)\.example\.com?$`,
			match:   []string{"a.example.co", "a.example.com"},
			noMatch: []string{"a.example.org"},
		},
		{
			name:    "multiline dollar anchor matches before newline",
			pattern: `(?im)\.example\.com$`,
			match:   []string{"a.example.com\n.other.org", "a.example.com"},
			noMatch: []string{"unrelated.org"},
		},
		{
			name:    "word boundary matches hyphenated label",
			pattern: `(?is)\bexample\.com$`,
			match:   []string{"foo-example.com", "example.com"},
			noMatch: []string{"fooexample.com"},
		},
		{
			name:    "single-label TLD suffix stays unindexed",
			pattern: `(?is)\.com$`,
			match:   []string{"anything.com"},
			noMatch: []string{"anything.org"},
		},
		{
			name:    "case-sensitive uppercase suffix stays unindexed",
			pattern: `(?-i)\.Example\.com$`,
			match:   []string{"a.Example.com"},
			noMatch: []string{"a.example.com"},
		},
		{
			name:    "optional boundary before domain suffix",
			pattern: `(?is)(?:^|\.)?example\.com$`,
			match:   []string{"example.com", "sub.example.com", "notexample.com"},
			noMatch: []string{"example.org"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := &regexDB{}
			db.set("r", &regexEntry{re: regexp.MustCompile(tc.pattern), band: PRIO_FEED_BLOCK})

			if len(db.domains) != 0 {
				t.Fatalf("db.domains = %v, want empty (must remain unindexed)", db.domains)
			}
			rt := newRegexRuntime()
			for _, q := range tc.match {
				scan := newRegexScan(rt, "DNSBL_Regex", false)
				name, rule := firstRegexMatch(db, q, &scan)
				if name != "r" || rule == nil {
					t.Errorf("firstRegexMatch(%q) = (%q, %v), want match", q, name, rule)
				}
			}
			for _, q := range tc.noMatch {
				scan := newRegexScan(rt, "DNSBL_Regex", false)
				name, rule := firstRegexMatch(db, q, &scan)
				if name != "" || rule != nil {
					t.Errorf("firstRegexMatch(%q) = (%q, %v), want no match", q, name, rule)
				}
			}
		})
	}
}

func TestFirstRegexMatchSkipsNonMatchingIndexedRules(t *testing.T) {
	db := &regexDB{}
	for i := range 50 {
		pattern := fmt.Sprintf(`(?is)^ads\.d%d\.example$`, i)
		db.set(fmt.Sprintf("r%d", i), &regexEntry{re: regexp.MustCompile(pattern), band: PRIO_FEED_BLOCK})
	}

	rt := newRegexRuntime()
	scan := newRegexScan(rt, "DNSBL_Regex", false)
	if name, rule := firstRegexMatch(db, "unrelated.org", &scan); name != "" || rule != nil || scan.rules != 0 {
		t.Fatalf("unrelated.org: got (%q, %v) with %d rules evaluated, want (\"\", nil) and 0 rules evaluated", name, rule, scan.rules)
	}

	scan = newRegexScan(rt, "DNSBL_Regex", false)
	if name, rule := firstRegexMatch(db, "ads.d25.example", &scan); name != "r25" || rule == nil || scan.rules != 1 {
		t.Fatalf("ads.d25.example: got (%q, %v) with %d rules evaluated, want (r25, non-nil) and 1 rule evaluated", name, rule, scan.rules)
	}
}

func TestSuffixAnchoredRegexReassignmentUpdatesIndex(t *testing.T) {
	db := &regexDB{}
	db.set("rule", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.a\.example$`), band: PRIO_FEED_BLOCK})
	if got := regexCandidates(db, "ads.a.example"); !slices.Equal(got, []string{"rule"}) {
		t.Fatalf("initial candidates for ads.a.example = %v, want [rule]", got)
	}
	if got := regexCandidates(db, "ads.b.example"); len(got) != 0 {
		t.Fatalf("initial candidates for ads.b.example = %v, want empty", got)
	}

	db.set("rule", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.b\.example$`), band: PRIO_FEED_BLOCK})
	if got := regexCandidates(db, "ads.a.example"); len(got) != 0 {
		t.Fatalf("after reassignment to b: candidates for ads.a.example = %v, want empty", got)
	}
	if got := regexCandidates(db, "ads.b.example"); !slices.Equal(got, []string{"rule"}) {
		t.Fatalf("after reassignment to b: candidates for ads.b.example = %v, want [rule]", got)
	}

	db.set("rule", &regexEntry{re: regexp.MustCompile(`(?is)general`), band: PRIO_FEED_BLOCK})
	if got := regexCandidates(db, "unrelated.org"); !slices.Equal(got, []string{"rule"}) {
		t.Fatalf("after reassignment to unindexed: candidates for unrelated.org = %v, want [rule]", got)
	}
}

func TestFirstRegexMatchPreservesInsertionOrderAcrossBuckets(t *testing.T) {
	rt := newRegexRuntime()

	// 1. Indexed rule inserted before unindexed rule: firstRegexMatch returns the indexed rule.
	db := &regexDB{}
	db.set("first-indexed", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.example\.com$`), band: PRIO_FEED_BLOCK})
	db.set("second-unindexed", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.`), band: PRIO_FEED_BLOCK})
	scan := newRegexScan(rt, "DNSBL_Regex", false)
	if name, rule := firstRegexMatch(db, "ads.example.com", &scan); name != "first-indexed" || rule == nil {
		t.Fatalf("indexed before unindexed: got (%q, %v), want first-indexed", name, rule)
	}

	// 2. Parent-suffix rule inserted before child-suffix rule: firstRegexMatch returns the parent rule.
	db = &regexDB{}
	db.set("parent-first", &regexEntry{re: regexp.MustCompile(`(?is)\.example\.com$`), band: PRIO_FEED_BLOCK})
	db.set("child-second", &regexEntry{re: regexp.MustCompile(`(?is)\.ads\.example\.com$`), band: PRIO_FEED_BLOCK})
	scan = newRegexScan(rt, "DNSBL_Regex", false)
	if name, rule := firstRegexMatch(db, "x.ads.example.com", &scan); name != "parent-first" || rule == nil {
		t.Fatalf("parent before child: got (%q, %v), want parent-first", name, rule)
	}

	// 3. Reassigning an anchored rule to unindexed preserves its original insertion order against later unindexed rules.
	db = &regexDB{}
	db.set("r1", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.a\.example$`), band: PRIO_FEED_BLOCK})
	db.set("r2", &regexEntry{re: regexp.MustCompile(`(?is)foo`), band: PRIO_FEED_BLOCK})
	db.set("r3", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.b\.example$`), band: PRIO_FEED_BLOCK})
	db.set("r1", &regexEntry{re: regexp.MustCompile(`(?is)foo`), band: PRIO_FEED_BLOCK})
	scan = newRegexScan(rt, "DNSBL_Regex", false)
	if name, rule := firstRegexMatch(db, "foo.other.org", &scan); name != "r1" || rule == nil {
		t.Fatalf("reassigned anchored->unindexed: got (%q, %v), want r1", name, rule)
	}
}

func TestTieKeepsListOrder(t *testing.T) {
	rt := newRegexRuntime()

	// 1. scanBlockBand / bestBlockRegex: indexed $important rule inserted before unindexed $important rule
	// must keep list-order attribution (and its response shape, e.g. NXDOMAIN log "3" vs VIP log "0").
	blockDB := &regexDB{}
	blockDB.set("first-indexed", &regexEntry{
		re: regexp.MustCompile(`(?is)^ads\.example\.com$`), important: true, band: PRIO_FEED_BLOCK_IMPORTANT,
		groupOwner: "DNSBL_First", groupOrigin: "feed", log: "3",
	})
	blockDB.set("second-unindexed", &regexEntry{
		re: regexp.MustCompile(`(?is)^ads\.`), important: true, band: PRIO_FEED_BLOCK_IMPORTANT,
		groupOwner: "DNSBL_Second", groupOrigin: "feed", log: "0",
	})
	cfg := evaluateConfig{dataDB: true, regexDB: true, importantRules: true, builtinLogFlag: "0", regex: rt}
	band, meta := scanBlockBand("ads.example.com", cfg, nil, nil, blockDB, nil)
	if band != PRIO_FEED_BLOCK_IMPORTANT || meta == nil || meta.key != "first-indexed" || meta.regex.log != "3" {
		t.Fatalf("scanBlockBand tie = (band=%d meta=%+v), want band=%d key=first-indexed log=3", band, meta, PRIO_FEED_BLOCK_IMPORTANT)
	}

	// End-to-end evaluateDomain re-attribution: lower-band dataDB match is superseded by the first $important regex.
	containers := matcherContainers{
		dataDB:           map[string]*blockEntry{"ads.example.com": {log: "0", index: 1, band: PRIO_FEED_BLOCK}},
		feedGroupIndexDB: map[int]feedGroup{1: {feed: "Base", group: "DNSBL_Base"}},
		regexDB:          blockDB,
	}
	dec := evaluateDomain("ads.example.com", "ads.example.com", "com", false, cfg, containers)
	if !dec.isFound || dec.feed != "first-indexed" || !dec.nxdomain {
		t.Fatalf("evaluateDomain tie = (isFound=%v feed=%q nxdomain=%v), want (true, first-indexed, true)", dec.isFound, dec.feed, dec.nxdomain)
	}

	// 2. scanAllowRegexBand / bestAllowRegex and layerPermit: indexed allow inserted before unindexed allow
	// at the same band keeps list-order attribution.
	allowDB := &regexDB{}
	allowDB.set("first-indexed-allow", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.example\.com$`), band: PRIO_FEED_ALLOW})
	allowDB.set("second-unindexed-allow", &regexEntry{re: regexp.MustCompile(`(?is)^ads\.`), band: PRIO_FEED_ALLOW})
	if allowBand, by := scanAllowRegexBand(rt, "ads.example.com", allowDB, nil); allowBand != PRIO_FEED_ALLOW || by != "first-indexed-allow" {
		t.Fatalf("scanAllowRegexBand tie = (%d, %q), want (%d, first-indexed-allow)", allowBand, by, PRIO_FEED_ALLOW)
	}
	if permitBand, rule := layerPermit("ads.example.com", cfg, matcherContainers{allowRegexDB: allowDB}); permitBand != PRIO_FEED_ALLOW || rule != "first-indexed-allow" {
		t.Fatalf("layerPermit tie = (%d, %q), want (%d, first-indexed-allow)", permitBand, rule, PRIO_FEED_ALLOW)
	}

	// 3. Parent-suffix rule inserted before child-suffix rule keeps list order in block, allow, and layerPermit scans.
	parentChildBlock := &regexDB{}
	parentChildBlock.set("parent-first", &regexEntry{re: regexp.MustCompile(`(?is)\.example\.com$`), band: PRIO_FEED_BLOCK_IMPORTANT, log: "3"})
	parentChildBlock.set("child-second", &regexEntry{re: regexp.MustCompile(`(?is)\.ads\.example\.com$`), band: PRIO_FEED_BLOCK_IMPORTANT, log: "0"})
	if band, meta := scanBlockBand("x.ads.example.com", cfg, nil, nil, parentChildBlock, nil); band != PRIO_FEED_BLOCK_IMPORTANT || meta == nil || meta.key != "parent-first" {
		t.Fatalf("scanBlockBand parent-before-child = (%d, %+v), want parent-first", band, meta)
	}

	parentChildAllow := &regexDB{}
	parentChildAllow.set("parent-allow", &regexEntry{re: regexp.MustCompile(`(?is)\.example\.com$`), band: PRIO_FEED_ALLOW})
	parentChildAllow.set("child-allow", &regexEntry{re: regexp.MustCompile(`(?is)\.ads\.example\.com$`), band: PRIO_FEED_ALLOW})
	if _, by := scanAllowRegexBand(rt, "x.ads.example.com", parentChildAllow, nil); by != "parent-allow" {
		t.Fatalf("scanAllowRegexBand parent-before-child = %q, want parent-allow", by)
	}
	if _, rule := layerPermit("x.ads.example.com", cfg, matcherContainers{allowRegexDB: parentChildAllow}); rule != "parent-allow" {
		t.Fatalf("layerPermit parent-before-child = %q, want parent-allow", rule)
	}
}

func TestSuffixAnchoredRegexEndToEndPrecedenceAndSnapshotReload(t *testing.T) {
	set := dnsbl.Set{
		BuiltinLogFlag: "0",
		Feeds: []dnsbl.Feed{
			{
				Name:    "AdFeed",
				Group:   "DNSBL_Ads",
				LogFlag: "1",
				Rows: []string{
					`/^[a-z0-9-]+\.ads\.example\.com$/$denyallow=safe.ads.example.com`,
					`/(?:^|\.)imp\.example\.org$/$important`,
					`@@/(?:^|\.)imp\.example\.org$/`,
					`/^[a-z]+\.cancelled\.example\.net$/`,
					`/^[a-z]+\.cancelled\.example\.net$/$badfilter`,
				},
			},
			contentOf("regex", "", "1", `000001 ^[a-z0-9-]+\.userblock\.example\.com$`),
			{Name: "UserAllow", Group: "DNSBL_OwnAllow", Provenance: "user", Mode: "permit", Rows: []string{`/^ok[0-9]+\.imp\.example\.org$/`}},
		},
	}

	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatal(err)
	}
	snap, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(snap.regexDB.domains["ads.example.com"]) == 0 {
		t.Fatalf("loaded regexDB missing anchor ads.example.com: domains=%v", snap.regexDB.domains)
	}
	if len(snap.regexDB.domains["imp.example.org"]) == 0 {
		t.Fatalf("loaded regexDB missing anchor imp.example.org: domains=%v", snap.regexDB.domains)
	}
	if len(snap.allowRegexDB.domains["imp.example.org"]) == 0 {
		t.Fatalf("loaded allowRegexDB missing anchor imp.example.org: domains=%v", snap.allowRegexDB.domains)
	}
	if len(snap.userRegexDB.domains["userblock.example.com"]) == 0 {
		t.Fatalf("loaded userRegexDB missing anchor userblock.example.com: domains=%v", snap.userRegexDB.domains)
	}
	if len(snap.userAllowRegexDB.domains["imp.example.org"]) == 0 {
		t.Fatalf("loaded userAllowRegexDB missing anchor imp.example.org: domains=%v", snap.userAllowRegexDB.domains)
	}
	if len(snap.regexDB.domains["cancelled.example.net"]) != 0 {
		t.Fatalf("$badfilter rule should not be indexed: domains=%v", snap.regexDB.domains)
	}

	cfg := evaluateConfig{
		regexDB:          snap.regexDB.len() > 0,
		allowRegexDB:     snap.allowRegexDB.len() > 0,
		userRegexDB:      snap.userRegexDB.len() > 0,
		userAllowRegexDB: snap.userAllowRegexDB.len() > 0,
		importantRules:   snap.importantRules,
		builtinLogFlag:   snap.builtinLogFlag,
		regex:            newRegexRuntime(),
	}
	containers := snap.containers()

	for _, tc := range []struct {
		name        string
		qName       string
		wantBlocked bool
	}{
		{"feed suffix regex blocks matching subdomain", "x1.ads.example.com", true},
		{"$denyallow excludes safe subdomain", "safe.ads.example.com", false},
		{"$important feed block beats feed allow", "bad.imp.example.org", true},
		{"user allow regex beats $important feed block", "ok1.imp.example.org", false},
		{"$badfilter cancels suffix regex", "foo.cancelled.example.net", false},
		{"user block regex blocks matching subdomain", "sub.userblock.example.com", true},
		{"unrelated domain is not blocked", "clean.other.org", false},
	} {
		dec := evaluateDomain(tc.qName, tc.qName, getTldFromName(tc.qName), false, cfg, containers)
		blocked := dec.isFound && !dec.inWhitelist
		if blocked != tc.wantBlocked {
			t.Errorf("%s (%s): blocked=%v (isFound=%v inWhitelist=%v), want %v", tc.name, tc.qName, blocked, dec.isFound, dec.inWhitelist, tc.wantBlocked)
		}
	}
}

func BenchmarkSuffixAnchoredRegexLookup(b *testing.B) {
	db := &regexDB{}
	for i := range 500 {
		pattern := fmt.Sprintf(`(?is)^[a-z0-9-]+\.ads%d\.example\.com$`, i)
		db.set(fmt.Sprintf("r%d", i), &regexEntry{re: regexp.MustCompile(pattern), band: PRIO_FEED_BLOCK})
	}
	rt := newRegexRuntime()
	b.ResetTimer()
	for range b.N {
		scan := newRegexScan(rt, "DNSBL_Regex", false)
		firstRegexMatch(db, "unrelated.example.org", &scan)
	}
}
