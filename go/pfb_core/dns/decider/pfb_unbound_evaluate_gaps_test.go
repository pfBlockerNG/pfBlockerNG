// Rows added after a mutation run over pfb_unbound_evaluate_test.go left them alive: the built-in discovery
// against the re-scan, the built-in strata's band under the numeric path, the tie order inside
// scanBlockBand, and the CNAME allow band taking the higher of the two names. The expected decisions of the evaluate
// rows were produced by running evaluate_domain in Python (uv run python, Python 3.11, this worktree), except where
// issue #5943 changed the order.
package decider

import "testing"

func TestEvaluateDomainBuiltinBands(t *testing.T) {
	fg := map[int]feedGroup{1: {"FeedA", "GroupA"}}
	// A built-in block outranks a feed's regex, also an important one, so the numeric re-scan keeps the discovered attribution.
	tied := func(over func(*evaluateConfig)) evaluateConfig {
		cfg := evCfg()
		cfg.importantRules, cfg.regexDB = true, true
		over(&cfg)
		return cfg
	}
	tldAllow := func(c *evaluateConfig) { c.tldAllow, c.tldAllowList = true, []string{"com"} }
	evCheck(t, "E1 the TLD_Allow discovery and a feed regex", evEval("x.example.net", "net", false, tied(tldAllow),
		matcherContainers{regexDB: evRegexDB(evRx("F#0", "example", PRIO_FEED_BLOCK)), feedGroupIndexDB: fg}),
		dd{isFound: true, nullBlocking: true, logType: "0", bType: "Python", pType: "Python", feed: "TLD_Allow", group: "DNSBL_TLD_Allow", bEval: "x.example.net", groupOwner: "DNSBL_TLD_Allow", groupOrigin: "builtin"})
	evCheck(t, "E2 the IDN discovery and a feed regex", evEval("xn--abc.example.com", "com", false,
		tied(func(c *evaluateConfig) { c.idnMode = IdnModeAll }),
		matcherContainers{regexDB: evRegexDB(evRx("F#0", "example", PRIO_FEED_BLOCK)), feedGroupIndexDB: fg}),
		dd{isFound: true, nullBlocking: true, logType: "0", bType: "Python", pType: "Python", feed: "IDN", group: "DNSBL_IDN", bEval: "xn--abc.example.com", groupOwner: "DNSBL_IDN", groupOrigin: "builtin"})
	if got := evEval("x.example.net", "net", false, tied(tldAllow),
		matcherContainers{regexDB: evRegexDB(evRx("F#0", "example", PRIO_FEED_BLOCK_IMPORTANT)), feedGroupIndexDB: fg}); !got.isFound || got.group != "DNSBL_TLD_Allow" {
		t.Errorf("E1b an important feed regex does not take over from the TLD_Allow discovery: got %+v", *got)
	}

	// The IDN blocks carry a band of their own, so under the numeric path with no allow they stand, where a
	// band of 0 would read as already overridden.
	cfg := evCfg()
	cfg.importantRules, cfg.idnMode = true, IdnModeAll
	evCheck(t, "E3a All-IDN under the numeric path, no allow", evEval("xn--any1234.uuid1011.com", "com", false, cfg, matcherContainers{}),
		dd{isFound: true, nullBlocking: true, logType: "0", bType: "Python", pType: "Python", feed: "IDN", group: "DNSBL_IDN", bEval: "xn--any1234.uuid1011.com", groupOwner: "DNSBL_IDN", groupOrigin: "builtin"})
	cfg.idnMode = IdnModeConfusable
	evCheck(t, "E3b Confusable block under the numeric path, no allow", evEval("xn--pple-43d.com", "com", false, cfg, matcherContainers{}),
		dd{isFound: true, nullBlocking: true, logType: "0", bType: "Python", pType: "Python", feed: "Homoglyph", group: "DNSBL_Homoglyph", bEval: "xn--pple-43d [аpple] Cyrillic Latin", groupOwner: "DNSBL_Homoglyph", groupOrigin: "builtin"})

	// E4: a CNAME target is allowed at the higher band of its own name (4) and the original name (2), against block 3.
	cfg = evCfg()
	cfg.dataDB, cfg.whiteDB, cfg.importantRules = true, true, true
	white := map[string]whiteEntry{"t.net": evWhite(false, false, 4), "orig.com": evWhite(false, false, 2)}
	evCheck(t, "E4 the CNAME allow takes the higher band of the two names", evaluateDomain("t.net", "orig.com", "net", true, cfg, matcherContainers{
		dataDB:           map[string]*blockEntry{"t.net": evBlk("1", 1, PRIO_FEED_BLOCK_IMPORTANT)},
		whiteDB:          white,
		ownWhiteDB:       white,
		feedGroupIndexDB: fg}),
		dd{isFound: true, inWhitelist: true, nullBlocking: true, logType: "1", bType: "DNSBL", pType: "Python", feed: "FeedA", group: "GroupA", bEval: "t.net", groupOwner: "GroupA", groupOrigin: "custom", allow: allowRule{band: 4, rule: "t.net"}})
}

// scanBlockBand keeps the first-scanned holder on a band tie: the deepest zone suffix, and data before zone.
func TestScanBlockBandTieOrder(t *testing.T) {
	cfg := evCfg()
	cfg.dataDB, cfg.zoneDB = true, true
	zone := map[string]*blockEntry{"evil.com": evBlk("1", 0, PRIO_FEED_BLOCK), "com": evBlk("1", 1, PRIO_FEED_BLOCK)}
	if band, meta := scanBlockBand("x.evil.com", cfg, nil, zone, nil, nil); band != PRIO_FEED_BLOCK || meta == nil || meta.kind != "zone" || meta.matched != "evil.com" {
		t.Errorf("two zone suffixes of one band: got (%d, %s), want (1, zone evil.com)", band, evMeta(meta))
	}
	data := map[string]*blockEntry{"x.evil.com": evBlk("1", 2, PRIO_FEED_BLOCK)}
	if band, meta := scanBlockBand("x.evil.com", cfg, data, zone, nil, nil); band != PRIO_FEED_BLOCK || meta == nil || meta.kind != "data" {
		t.Errorf("data and zone of one band: got (%d, %s), want (1, data)", band, evMeta(meta))
	}
}

// An empty query name evaluates no allow regex, even one that matches the empty string.
func TestScanAllowRegexBandEmptyNameMatchesNothing(t *testing.T) {
	rt := newRegexRuntime()
	matchAll := evRegexDB(evRx("R", "", PRIO_FEED_ALLOW))
	if got, _ := scanAllowRegexBand(rt, "", matchAll, matchAll); got != 0 {
		t.Errorf("band = %d, want 0 for an empty query name", got)
	}
	if got, _ := scanAllowRegexBand(rt, "x.example", matchAll, nil); got != PRIO_FEED_ALLOW {
		t.Errorf("control: band = %d, want %d for a named query", got, PRIO_FEED_ALLOW)
	}
}
