// The RAM gate of ADR-10's live DNSBL update, which the Update worker's snapshot build keeps (snapshot_file.go), and the
// composition of a build's tables into a snapshot.
package decider

import (
	"cmp"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// RELOAD_BYTES_PER_ENTRY is half of what the gate charges for a row, 552 B; a regex's compiled program is charged on top. Measured (issue
// #6776: 1 to 10 million names of about 21 characters, peak of the worker with its rows plus that of Core), a row that names a domain costs at most
// 380 B if it blocks and 535 B if it allows. The text of long regex, $badfilter and cosmetic rows is not covered.
// With worker-built Vellum maps (#6819), the sum of those peaks on Linux amd64 was at most 420 B per row at 1, 6 and 10 million
// names (mixed exact and Adblock wildcard blocks, or all permits). The 552 B charge still covers these builds.
// RELOAD_RAM_HEADROOM_BYTES is what the projection must leave free of the box's total RAM.
const (
	RELOAD_BYTES_PER_ENTRY    = 276
	RELOAD_RAM_HEADROOM_BYTES = 64 * 1024 * 1024
)

// ReloadRAMBudget is the most a build's rows may retain on a box of total bytes: the both-resident transient of a build
// (two copies) plus the headroom must fit.
func ReloadRAMBudget(total uint64) uint64 { return reloadRAMBudget(total) }

// reloadRAMBudget is the most a build's rows may retain on a box of total bytes: the both-resident transient of a build
// (two copies) plus the headroom must fit.
func reloadRAMBudget(total uint64) uint64 {
	if total < RELOAD_RAM_HEADROOM_BYTES {
		return 0
	}
	return (total - RELOAD_RAM_HEADROOM_BYTES) / 2
}

// reloadRAMGateBytesOK is _reload_ram_gate_ok for a set whose rows retain retained bytes in all: whether they fit the box's
// budget. Unknown RAM, or less than the headroom, declines, fail closed.
func reloadRAMGateBytesOK(retained uint64, totalRAM func() (uint64, bool)) bool {
	total, ok := totalRAM()
	return ok && total >= RELOAD_RAM_HEADROOM_BYTES && retained <= reloadRAMBudget(total)
}

// reloadRowRegex is the ABP regex rule build() parses from a row of provenance of a compilesRegex feed, if any: one parse_abp
// keeps (not cosmetic, its options supported), its $badfilter rows included, for pruneBadfilter. Whether build() compiles
// it is reloadRuleCompiled.
func reloadRowRegex(row, provenance, feed string) *rule {
	stripped := pyStrip(row)
	if !dnsblIsAbpRuleLine(stripped) {
		return nil
	}
	if _, _, _, ok := dnsblParseAbpRegex(stripped); !ok {
		return nil
	}
	r := parseAbp(stripped, provenance, feed, "", "", rejectTally{})
	if r == nil || r.target != RULE_TARGET_REGEX {
		return nil
	}
	return r
}

// reloadRuleCompiled is whether build() compiles a regex rule pruneBadfilter kept: dnsblReduceRegex cannot fold it to a
// domain.
func reloadRuleCompiled(r rule) bool {
	_, _, reduced := dnsblReduceRegex(r.keyOrPattern)
	return !reduced
}

// compilesRegex is whether build() compiles the regex rules of f: one that denies, and a Custom List also on Permit, where its rules are allows.
func compilesRegex(f dnsbl.Feed) bool { return f.Mode != "permit" || f.Provenance == RULE_PROV_USER }

// IsRegexRule reports whether a feed's staged row is a regex rule build() compiles for a compilesRegex feed: an ABP regex
// rule, block or allow, that is no $badfilter and that no domain can stand for. The per-feed stage counts a download's
// regex rules with it against regexrules.REGEX_FEED_MAX_RULES.
func IsRegexRule(row string) bool {
	_, ok := RegexRulePattern(row)
	return ok
}

// RegexRulePattern is the pattern of a feed's staged row when IsRegexRule holds for it: the pattern the decider compiles.
// The per-feed stage measures it against regexrules.REGEX_FEED_MAX_INSTS.
func RegexRulePattern(row string) (string, bool) {
	r := reloadRowRegex(row, RULE_PROV_FEED, "")
	if r == nil || r.badfilter || !reloadRuleCompiled(*r) {
		return "", false
	}
	return r.keyOrPattern, true
}

// feedRegexRules is every feed regex rule build() compiles from set, a set capRegexFeeds has capped, in its order: the
// regex rows of each compilesRegex feed's body (the last rows of its name), pruned by the feeds' $badfilter rules, that no domain
// can stand for.
func feedRegexRules(set dnsbl.Set) []rule {
	bodies := map[string][]string{}
	for _, f := range set.Feeds {
		bodies[f.Name] = f.Rows
	}
	var rules []rule
	for _, f := range set.Feeds {
		if !compilesRegex(f) {
			continue
		}
		provenance := RULE_PROV_FEED
		if f.Provenance == "user" {
			provenance = RULE_PROV_USER
		}
		for _, row := range bodies[f.Name] {
			if r := reloadRowRegex(row, provenance, f.Name); r != nil {
				rules = append(rules, *r)
			}
		}
	}
	survivors, _, _ := pruneBadfilter(rules)
	return slices.DeleteFunc(survivors, func(r rule) bool { return !reloadRuleCompiled(r) })
}

// RegexFeedLoad is what one feed's served regex rules cost every query that reaches them: their count and their compiled
// instructions in all.
type RegexFeedLoad struct {
	Feed         string
	Rules, Insts int
}

// HeavyRegexFeeds is each feed of set whose served regex rules are more than regexrules.REGEX_FEED_WARN_RULES, or hold more
// than regexrules.REGEX_FEED_WARN_INSTS instructions, in the order the build first compiles a rule of it (an unnamed feed
// is "DNSBL"). Every one of those rules is still served; the caller warns of the cost.
func HeavyRegexFeeds(set dnsbl.Set, regexCap bool) []RegexFeedLoad {
	capped, _ := capRegexFeeds(set, regexCap)
	return heavyRegexFeeds(capped, regexCap)
}

// heavyRegexFeeds is HeavyRegexFeeds of a set capRegexFeeds has capped.
func heavyRegexFeeds(set dnsbl.Set, regexCap bool) []RegexFeedLoad {
	var loads []RegexFeedLoad
	at := map[string]int{}
	for _, r := range feedRegexRules(set) {
		p, err := regexrules.Measure(r.keyOrPattern, regexCap)
		if err != nil {
			continue // not served
		}
		feed := cmp.Or(r.feed, "DNSBL")
		i, ok := at[feed]
		if !ok {
			i, at[feed] = len(loads), len(loads)
			loads = append(loads, RegexFeedLoad{Feed: feed})
		}
		loads[i].Rules++
		loads[i].Insts += p.Insts
	}
	return slices.DeleteFunc(loads, func(l RegexFeedLoad) bool {
		return l.Rules <= regexrules.REGEX_FEED_WARN_RULES && l.Insts <= regexrules.REGEX_FEED_WARN_INSTS
	})
}

// ValidConditionalFeedRule reports whether the builder can use a staged conditional download row.
func ValidConditionalFeedRule(row string, regexCap bool) bool {
	r := parseAbp(pyStrip(row), RULE_PROV_FEED, "", "", "", nil)
	if r == nil {
		return false
	}
	if r.target == RULE_TARGET_REGEX {
		if _, domain, folded := dnsblReduceRegex(r.keyOrPattern); folded {
			return validConditionalFold(domain)
		}
		_, err := regexrules.Compile(r.keyOrPattern, regexCap)
		return err == nil
	}
	return true
}

func validConditionalFold(domain string) bool {
	return dnsblWithinWireCaps(domain) && !dnsblIsNumericHost(domain)
}

// IgnoredRule reports whether row, as a Custom List stages it, is an Adblock rule that the build makes nothing of: one of a page or a path, one
// with an option that DNSBL does not know, or a $badfilter, which takes out no rule of the user.
func IgnoredRule(row string) bool {
	stripped := pyStrip(row)
	if !dnsblIsAbpRuleLine(stripped) {
		return false
	}
	r := parseAbp(stripped, RULE_PROV_USER, "", "", "", nil)
	if r == nil || r.badfilter {
		return true
	}
	if r.target == RULE_TARGET_REGEX && len(r.denyAllow) > 0 {
		_, domain, folded := dnsblReduceRegex(r.keyOrPattern)
		return folded && !validConditionalFold(domain)
	}
	return false
}

// composeSnapshot is a new snapshot of build's tables.
func composeSnapshot(build *buildResult) *snapshot {
	next := newSnapshot()
	next.dataDB, next.zoneDB, next.feedGroupIndexDB, next.whiteDB = build.dataDB, build.zoneDB, build.feedGroupIndexDB, build.whiteDB
	next.pslRules, next.builtinLogFlag, next.rejects = build.pslRules, build.builtinLogFlag, build.rejects
	next.top1m, next.top1mSpared = build.top1m, build.top1mSpared
	next.regexDB, next.allowRegexDB, next.userRegexDB, next.userAllowRegexDB = build.regexDB, build.allowRegexDB, build.userRegexDB, build.userAllowRegexDB
	next.importantRules = build.importantRules || next.userRegexDB.len() > 0
	return next
}
