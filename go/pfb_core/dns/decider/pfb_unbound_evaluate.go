// Go translation of src/usr/local/pkg/pfblockerng/pfb_unbound.py, the decision evaluator: the regex scan machinery
// (5606-5800), the band resolution and its scans (7130-7343), _tld_allow_blocks and evaluate_domain (7371-7676),
// _evaluate_cfg (7679-7731) and get_tld / get_tld_from_name (2757-2795).
//
// Every function here reads only its arguments: evaluateDomain takes the cfg and containers the query's one snapshot
// produced (see evaluateCfg), so a swap that lands mid-query never reaches it. The module globals the regex scans
// keep in Python (_regex_warned, the prefilter index slots) are a regexRuntime the pfbUnbound holds.
package decider

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// REGEX_REFUSAL_LOG_MAX: the first this many refusal lines of a regex list are written, the rest are counted into one
// summary line.
const REGEX_REFUSAL_LOG_MAX = 20

// regexRuntime is what the regex scans keep in module globals in Python: the set that rate-limits the slow-match
// warnings to one line per rule and one per list. It is shared by every concurrent query of a module, hence the mutex.
// Literal hostname masks and suffix-anchored regexes are indexed by domain anchor in the snapshot.
type regexRuntime struct {
	mu     sync.Mutex
	warned map[string]struct{}
	// timedSearch is _regex_timed_search; tests replace it with a fixed measurement.
	timedSearch func(re *regexp.Regexp, qName string) (matched bool, elapsedMs float64)
}

func newRegexRuntime() *regexRuntime {
	return &regexRuntime{warned: map[string]struct{}{}, timedSearch: regexTimedSearch}
}

// reset is Python's `_regex_warned.clear()`, run on every (re)load so a swapped-in list warns afresh.
func (r *regexRuntime) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.warned)
}

// firstWarning adds key to the warned set and reports whether it was not in it yet.
func (r *regexRuntime) firstWarning(key string) bool {
	if r.warned == nil { // a trace's: it warns of nothing
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.warned[key]; ok {
		return false
	}
	r.warned[key] = struct{}{}
	return true
}

// shortcut: Python times a match with time.thread_time (per-thread CPU, so a descheduled thread is not reported slow)
// and falls back to time.perf_counter where it is absent. A goroutine migrates between threads and Go has no
// per-goroutine CPU clock, so this is Python's own fallback, the wall clock: a descheduled goroutine can only
// over-report, which writes a spurious slow-match warning and never changes a decision. Upgrade if the warning proves
// noisy on a loaded box.
func regexTimedSearch(re *regexp.Regexp, qName string) (bool, float64) {
	start := time.Now()
	matched := re.MatchString(qName)
	return matched, float64(time.Since(start)) / float64(time.Millisecond)
}

// warnSlow logs ONE warning per rule when a match of rule name of the list label took elapsedMs, over warnMs (always
// REGEX_WARN_MS_DEFAULT in a scan; a parameter so that the tests can pin the log line under any ceiling). Rule
// names repeat across lists, so a rule is known by its list and its name. Warn only: the rule stays loaded.
func (r *regexRuntime) warnSlow(name string, elapsedMs, warnMs float64, label string) {
	if elapsedMs <= warnMs || !r.firstWarning(label+":"+name) {
		return
	}
	pyStderr(fmt.Sprintf("[pfBlockerNG]: slow %s regex [ %s ] took %.1f ms (warn ceiling %.1f ms)\n", label, name, elapsedMs, warnMs))
}

// regexScan is one pass over one regex list: it times every match, warns per slow rule, and report writes the ONE
// per-list line (per load) when the rules of the pass summed over the warn ceiling. A pass that stops on its first
// match reports what it timed.
type regexScan struct {
	rt        *regexRuntime
	label     string
	rules     int
	totalMs   float64
	slowest   string
	slowestMs float64
}

// newRegexScan starts a pass over the list of group; a user list is labelled apart from the feed list of the same
// group, and warns for its rules apart too.
func newRegexScan(rt *regexRuntime, group string, user bool) regexScan {
	label := group
	if user {
		label = "user " + group
	}
	return regexScan{rt: rt, label: label}
}

func (s *regexScan) search(name string, rule *regexEntry, qName string) bool {
	if rule.mask != nil { // too cheap to time
		return rule.mask.match(qName) && !denyAllowExcludes(qName, rule.denyAllow)
	}
	matched, elapsedMs := s.rt.timedSearch(rule.re, qName)
	s.rt.warnSlow(name, elapsedMs, REGEX_WARN_MS_DEFAULT, s.label)
	s.rules++
	s.totalMs += elapsedMs
	if elapsedMs > s.slowestMs {
		s.slowest, s.slowestMs = name, elapsedMs
	}
	return matched && !denyAllowExcludes(qName, rule.denyAllow)
}

func (s *regexScan) report() {
	if s.totalMs <= REGEX_WARN_MS_DEFAULT || !s.rt.firstWarning("list:"+s.label) {
		return
	}
	pyStderr(fmt.Sprintf("[pfBlockerNG]: slow %s regex list scan took %.1f ms over %d rules (warn ceiling %.1f ms); slowest [ %s ] %.1f ms\n",
		s.label, s.totalMs, s.rules, REGEX_WARN_MS_DEFAULT, s.slowest, s.slowestMs))
}

// regexCandidates returns general patterns plus hostname masks and suffix-anchored regexes indexed under qName and its suffixes.
//
// shortcut: Python buckets the rules by the first character of a literal that every match must contain (read from
// CPython's private re._parser) and skips the rules whose literal the query lacks. That prefilter only drops rules
// that cannot match, so the blocked / allowed verdict and its band are the same with every rule a candidate. Two
// observable differences remain. (1) Go times every rule of the list where Python times only the prefilter
// candidates, so the per-list slow-scan line (the rule count and the slowest rule) can differ from Python's; it is
// log text only, no decision reads it. (2) Candidates keep list order, where Python iterates a set (hash order, which
// varies with PYTHONHASHSEED): when two rules of one list match at the SAME band, the one scanned first holds the
// meta, so the feed, group, group_owner and group_origin the band re-scan re-attributes to can differ from Python's
// pick; the band, and so the decision, cannot. General patterns keep their list order, followed by literal hostname
// candidates from the closest suffix out. The slice may share the index's storage; never modify it.
func regexCandidates(regexDB *regexDB, qName string) []string {
	if regexDB == nil {
		return nil
	}
	if regexDB.domains == nil {
		return regexDB.names
	}
	var candidates []string
	for suffix := range iterDomainSuffixes(qName) {
		if indexed := regexDB.domains[suffix]; len(indexed) > 0 {
			if candidates == nil {
				candidates = slices.Clone(regexDB.unindexed)
			}
			candidates = append(candidates, indexed...)
		}
	}
	if candidates == nil {
		return regexDB.unindexed
	}
	return candidates
}

// orderedRegexCandidates is regexCandidates restored to list insertion order whenever a query hits a domain bucket,
// so tie-breaking attribution and response shape match a full linear scan while non-matching queries stay zero-alloc.
func orderedRegexCandidates(regexDB *regexDB, qName string) []string {
	candidates := regexCandidates(regexDB, qName)
	if regexDB != nil && regexDB.domains != nil && len(candidates) > len(regexDB.unindexed) && len(candidates) > 1 {
		slices.SortFunc(candidates, func(a, b string) int {
			return cmp.Compare(regexDB.order[a], regexDB.order[b])
		})
	}
	return candidates
}

// blockMeta describes the entry that carries the best block band, so the caller can re-attribute feed / group /
// log_type / b_type / b_eval to the rule that actually won (issue #47): kind "data" (b_type DNSBL, b_eval the query),
// "zone" (b_type TLD, matched the suffix) or "regex" (feed = key, group DNSBL_Regex).
type blockMeta struct {
	kind    string
	key     string
	matched string
	block   *blockEntry // data and zone
	regex   *regexEntry // regex
}

// bestBlockRegex folds the matching rules among candidates of one block-regex list into (best, bestMeta): a rule
// replaces the holder only with a strictly higher band. A regex payload is not a blockEntry, so its band is read
// directly where Python calls _block_entry_band.
func bestBlockRegex(regexDB *regexDB, candidates []string, qName string, scan *regexScan, best int, bestMeta *blockMeta) (int, *blockMeta) {
	for _, key := range candidates {
		rule, _ := regexDB.get(key)
		if scan.search(key, rule, qName) {
			if band := rule.band; band > best {
				best, bestMeta = band, &blockMeta{kind: "regex", key: key, regex: rule}
			}
		}
	}
	scan.report()
	return best, bestMeta
}

// bestAllowRegex is the highest allow band among the matching rules of candidates of one allow-regex list and best, with the rule that has it.
func bestAllowRegex(allowRegexDB *regexDB, candidates []string, qName string, scan *regexScan, best int, by string) (int, string) {
	for _, key := range candidates {
		rule, _ := allowRegexDB.get(key)
		if scan.search(key, rule, qName) && rule.band > best {
			best, by = rule.band, key
		}
	}
	scan.report()
	return best, by
}

// scanBlockBand is the highest block band that matches qName across dataDB (exact), zoneDB (the suffix walk) and the
// block-regex DBs (the user list, then the feed list), AND the winning entry that carries it; (0, nil) when nothing
// matched. The numeric band resolution takes the max block band (decide() semantics), where the fast-path discovery
// short-circuits on the first hit. On a tie the first scanned kind (data, zone, regex; the user list before the feed
// one) holds the meta, and the caller only re-attributes when this band strictly exceeds the discovered one.
func scanBlockBand(qName string, cfg evaluateConfig, dataDB, zoneDB map[string]*blockEntry, regexDB, userRegexDB *regexDB) (int, *blockMeta) {
	best := 0
	var bestMeta *blockMeta
	if cfg.dataDB {
		if entry := cfg.dataEntry(qName, dataDB); entry != nil {
			if band := blockEntryBand(entry); band > best {
				best, bestMeta = band, &blockMeta{kind: "data", block: entry}
			}
		}
	}
	if cfg.zoneDB {
		for q := range iterDomainSuffixes(qName) {
			if entry := cmp.Or(zoneDB[q], cfg.hashes.zoneEntry(q)); entry != nil {
				if entry = zoneEntryFor(qName, q, entry, cfg.top1mOff); entry != nil {
					if band := blockEntryBand(entry); band > best {
						best, bestMeta = band, &blockMeta{kind: "zone", block: entry, matched: q}
					}
				}
			}
		}
	}
	if qName != "" {
		// Each match is timed (ADR-07): a rule over the warn ceiling logs once, a list over it in total logs once, the
		// same policy as the discovery scan; no rule is removed from the live DBs.
		if cfg.userRegexDB {
			scan := newRegexScan(cfg.regex, "DNSBL_Regex", true)
			best, bestMeta = bestBlockRegex(userRegexDB, orderedRegexCandidates(userRegexDB, qName), qName, &scan, best, bestMeta)
		}
		if cfg.regexDB {
			scan := newRegexScan(cfg.regex, "DNSBL_Regex", false)
			best, bestMeta = bestBlockRegex(regexDB, orderedRegexCandidates(regexDB, qName), qName, &scan, best, bestMeta)
		}
	}
	return best, bestMeta
}

// scanAllowRegexBand is the highest allow band over the allow-regex (@@/re/) entries, the user list then the feed
// list, that match qName, and the rule that has it; 0 if none match. Each match is timed like scanBlockBand's.
func scanAllowRegexBand(rt *regexRuntime, qName string, allowRegexDB, userAllowRegexDB *regexDB) (best int, by string) {
	if qName == "" {
		return 0, ""
	}
	if userAllowRegexDB.len() > 0 {
		scan := newRegexScan(rt, "DNSBL_AllowRegex", true)
		best, by = bestAllowRegex(userAllowRegexDB, orderedRegexCandidates(userAllowRegexDB, qName), qName, &scan, best, by)
	}
	if allowRegexDB.len() > 0 {
		scan := newRegexScan(rt, "DNSBL_AllowRegex", false)
		best, by = bestAllowRegex(allowRegexDB, orderedRegexCandidates(allowRegexDB, qName), qName, &scan, best, by)
	}
	return best, by
}

// firstRegexMatch is the first rule of one block-regex list that matches qName in insertion order as (name, payload),
// or ("", nil). Domain-indexed rules for unrelated suffixes are skipped via orderedRegexCandidates. The pass is timed
// through scan and reports what it timed even when it stops on the match.
func firstRegexMatch(regexDB *regexDB, qName string, scan *regexScan) (string, *regexEntry) {
	var foundName string
	var found *regexEntry
	for _, key := range orderedRegexCandidates(regexDB, qName) {
		rule, _ := regexDB.get(key)
		if scan.search(key, rule, qName) {
			foundName, found = key, rule
			break
		}
	}
	scan.report()
	return foundName, found
}

// allowRule is the strongest allow found so far: its band, 0 for none, the rule as a trace names it, and whether it is a temporary unlock.
type allowRule struct {
	band   int
	rule   string
	unlock bool
}

func (a *allowRule) take(band int, rule string, unlock bool) {
	if band > a.band {
		*a = allowRule{band, rule, unlock}
	}
}

// takeWhite takes the whitelist entry that allows name: an unlock only where no lasting entry is as strong.
func (a *allowRule) takeWhite(name string, containers matcherContainers) {
	band, rule := whiteRule(name, containers.whiteDB, containers.hashes) // the lasting entries too
	if band <= a.band {
		return
	}
	own, lasting := whiteRule(name, containers.ownWhiteDB, containers.hashes)
	if own == band {
		rule = lasting
	}
	*a = allowRule{band, rule, own < band}
}

// resolveNumericAllow is the numeric band resolution (ADR.md SS2): the strongest ALLOW, which overrides the matched BLOCK (the
// name resolves) when its band is no lower, mapped onto in_whitelist so the downstream null-blocking logic is shared with the fast path.
// A block always matched here (the caller gates on is_found); blockBand is its highest matching band. Blocked iff
// blockBand > allow band; with no allow match the allow band is 0, so the block stands.
func resolveNumericAllow(qName, qNameOriginal string, isCname bool, cfg evaluateConfig, containers matcherContainers, blockBand int) (allow allowRule) {
	if cfg.whiteDB {
		allow.takeWhite(qName, containers)
		if isCname {
			allow.takeWhite(qNameOriginal, containers)
		}
	}
	if cfg.userAllowRegexDB || cfg.allowRegexDB {
		band, rule := scanAllowRegexBand(cfg.regex, qName, containers.allowRegexDB, containers.userAllowRegexDB)
		allow.take(band, rule, false)
		if isCname && allow.band < blockBand {
			band, rule = scanAllowRegexBand(cfg.regex, qNameOriginal, containers.allowRegexDB, containers.userAllowRegexDB)
			allow.take(band, rule, false)
		}
	}
	return allow
}

// blockGroupFields is the entry's group_owner / group_origin, where Python reads .get("group_owner", group) and
// .get("group_origin", "custom").
func blockGroupFields(entry *blockEntry, group string) (owner, origin string) {
	owner, origin = group, "custom"
	if entry.hasGroupOwner {
		owner = entry.groupOwner
	}
	if entry.hasGroupOrigin {
		origin = entry.groupOrigin
	}
	return owner, origin
}

// lastLabel is s.rsplit(".", 1)[-1].
func lastLabel(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// tldAllowBlocks reports whether PSL-aware TLD-Allow should create its synthetic block.
//
// shortcut: Python falls back to cfg["psl_rules"] / cfg["psl_allow_private"] when a hand-built containers dict lacks
// the key; matcherContainers always carries both, so the cfg fallback has no Go counterpart.
func tldAllowBlocks(qName, tld string, cfg evaluateConfig, containers matcherContainers) bool {
	if !cfg.tldAllow {
		return false
	}
	selected := cfg.tldAllowList
	if len(selected) == 0 {
		selected = containers.tldAllowRoots
	}
	roots := selectedTldRoots(selected)
	if len(roots) == 0 || tld == "" {
		return false
	}
	labels, err := pslNormalizeQuery(strings.TrimRight(qName, "."))
	if err != nil {
		// Structurally invalid names cannot be matched safely; fail closed.
		return true
	}
	icannSets, combinedSets := containers.pslRules.index()
	icannSuffix, publicSuffix := pslPrevailing(labels, icannSets, combinedSets)
	for _, suffix := range [4]string{icannSuffix, publicSuffix, lastLabel(icannSuffix), lastLabel(publicSuffix)} {
		if slices.Contains(roots, suffix) {
			return false
		}
	}
	// The allow toggle stands alone: PRIVATE recognition (psl_include_private) gates wildcard CLASSIFICATION only,
	// never TLD-Allow precision.
	if containers.pslAllowPrivate && strings.Count(publicSuffix, ".") > strings.Count(icannSuffix, ".") {
		return false
	}
	return true
}

// evaluateConfig is the per-query cfg dict evaluate_domain reads, built by evaluateCfg from one snapshot. The
// presence gates (the <x>DB fields) say whether that list is non-empty. cfg's psl_rules / psl_include_private /
// psl_allow_private are not here: evaluate_domain only reads them as a fallback for a containers dict without them.
type evaluateConfig struct {
	dataDB                      bool
	zoneDB                      bool
	tldAllow                    bool
	tldAllowList                []string
	idnMode                     IdnMode
	pythonIdnBlockMalicious     bool
	pythonIdnEscalateSuspicious bool
	regexDB                     bool
	whiteDB                     bool
	allowRegexDB                bool
	userRegexDB                 bool
	userAllowRegexDB            bool
	importantRules              bool
	builtinLogFlag              string
	regex                       *regexRuntime
	policyID                    string // the Group Policy whose layer it is, "" for Baseline: a policy permits too, and its TOP1M list does
	merged                      bool   // a layer whose verdicts are merged with those of others: any but a Baseline that is alone
	// top1mOff: a policy before this layer turned TOP1M off, so what its list took out of dataDB, top1mSpared, blocks again.
	top1mOff    bool
	top1mSpared map[string]*blockEntry
	hashes      *nameHashes
}

// turnOff is cfg without the features that the policies before the layer turned off. CNAME Validation, No-AAAA and SafeSearch are
// operate's.
func (cfg evaluateConfig) turnOff(off Features) evaluateConfig {
	if off&FeatureTLDAllow != 0 {
		cfg.tldAllow = false
	}
	if off&FeatureIDN != 0 {
		cfg.idnMode = IdnModeOff
	}
	cfg.top1mOff = off&FeatureTop1m != 0
	return cfg
}

// dataEntry is the exact-match entry that lists a name, also one that TOP1M spared where it is off.
func (cfg evaluateConfig) dataEntry(qName string, dataDB map[string]*blockEntry) *blockEntry {
	if cfg.top1mOff { // a name in both is blocked first by the feed that TOP1M filters
		if spared := cmp.Or(cfg.top1mSpared[qName], cfg.hashes.sparedEntry(qName)); spared != nil {
			return spared
		}
	}
	return cmp.Or(dataDB[qName], cfg.hashes.dataEntry(qName))
}

// layerPermit is what of a layer permits qName, and at which band: its own rules and lists, not the temporary unlocks, and its
// TOP1M list, which comes after every feed's rule and before the administrator's. The band is 0 and the rule "" when nothing does.
func layerPermit(qName string, cfg evaluateConfig, containers matcherContainers) (band int, rule string) {
	band, rule = whiteRule(qName, containers.ownWhiteDB, containers.hashes)
	if band > PRIO_SETTING_BLOCK {
		return band, rule
	}
	for _, db := range []*regexDB{containers.userAllowRegexDB, containers.allowRegexDB} {
		if db.len() == 0 || qName == "" {
			continue
		}
		scan := newRegexScan(cfg.regex, "DNSBL_AllowRegex", db == containers.userAllowRegexDB)
		for _, name := range orderedRegexCandidates(db, qName) {
			entry, _ := db.get(name)
			if entry.band > band && scan.search(name, entry, qName) {
				band, rule = entry.band, name
			}
		}
		scan.report()
	}
	if band < PRIO_FEED_ALLOW_IMPORTANT && !cfg.top1mOff && (top1mListed(qName, containers.top1m) || containers.hashes.top1mLists(qName)) {
		band, rule = PRIO_FEED_ALLOW_IMPORTANT, "TOP1M"
	}
	return band, rule
}

// userPermit is layerPermit of the user's own rules alone.
func userPermit(qName string, cfg evaluateConfig, containers matcherContainers) (band int, rule string) {
	containers.allowRegexDB, cfg.top1mOff = nil, true
	if band, rule = layerPermit(qName, cfg, containers); band <= PRIO_SETTING_BLOCK {
		return 0, ""
	}
	return band, rule
}

// settingBlock is the block of a setting that judges a name by itself: TLD Allow or IDN Blocking.
type settingBlock struct{ feed, group, bEval string }

// blockOfSetting is the block that TLD Allow or IDN Blocking gives qName, nil for none, or the alert for a name that Confusable only
// reports, which still resolves (ADR-08).
func blockOfSetting(qName, tld string, cfg evaluateConfig, containers matcherContainers) (*settingBlock, *idnAlert) {
	if tldAllowBlocks(qName, tld, cfg, containers) {
		return &settingBlock{"TLD_Allow", "DNSBL_TLD_Allow", qName}, nil
	}
	// idn_mode is the three-valued selector; any other value decides as Off. All-IDN blocks every xn-- query.
	if idnModeDecision(qName, cfg.idnMode) {
		return &settingBlock{"IDN", "DNSBL_IDN", qName}, nil
	}
	if cfg.idnMode != IdnModeConfusable {
		return nil, nil
	}
	// Decode + TR39 mixed-script analysis, PER-LABEL, gated by is_idn_domain (a non-xn-- query pays nothing). classify_idn is
	// decode-safe: a malformed label is FLAGGED, never raised.
	action, verdict := idnConfusableAction(qName, cfg.pythonIdnBlockMalicious, cfg.pythonIdnEscalateSuspicious)
	if action == IDN_ACT_NONE || verdict == nil { // legit, or a non-xn-- name
		return nil, nil
	}
	// The dual form (xn-- [decoded] script) makes the log line actionable, where the bare A-label is not.
	b := settingBlock{IDN_FEED_SUSPECT, IDN_GROUP_SUSPECT, idnDualForm(verdict)}
	if verdict.severity == SEV_MALICIOUS {
		b.feed, b.group = IDN_FEED_MALICIOUS, IDN_GROUP_MALICIOUS
	}
	if action == IDN_ACT_ALERT {
		return nil, &idnAlert{feed: b.feed, group: b.group, bEval: b.bEval}
	}
	return &b, nil
}

func evaluateDomain(qName, qNameOriginal, tld string, isCname bool, cfg evaluateConfig, containers matcherContainers) *dnsblDecision {
	isFound := false
	logType := ""
	inWhitelist := false
	var allow allowRule
	temporary, lock := "", lockOf(qName, containers.lockDB) // the lock that covers the name, or the name asked
	locked := lock != ""
	if !locked && isCname {
		lock = lockOf(qNameOriginal, containers.lockDB)
	}
	nullBlocking := true
	nxdomain := false
	bType := "Python"
	pType := "Python"
	feed := "Unknown"
	group := "Unknown"
	groupOwner := ""
	groupOrigin := ""
	bEval := ""
	// ADR-08: a Confusable-mode ALERT (non-blocking) records its attribution here so operate() can log it while the
	// name still resolves; nil on the common path.
	var alert *idnAlert
	// blockBand carries the discovered block's numeric band into the numeric resolution below; the fast path
	// never reads it.
	blockBand := 0

	// Discovery: data (exact), zone (wildcard), tld-allow, idn, block-regex. The first match is the block found; its band ranks it.
	if cfg.dataDB {
		if dataEntry := cfg.dataEntry(qName, containers.dataDB); dataEntry != nil {
			isFound = true
			logType = dataEntry.log
			feed, group = resolveFeedGroup(dataEntry.index, containers.feedGroupIndexDB)
			groupOwner, groupOrigin = blockGroupFields(dataEntry, group)
			bType = "DNSBL"
			bEval = qName
			blockBand = blockEntryBand(dataEntry)
		}
	}

	if !isFound && cfg.zoneDB {
		matchedQ, zoneEntry := zoneMatch(qName, containers.zoneDB, containers.hashes, cfg.top1mOff)
		if zoneEntry != nil {
			isFound = true
			logType = zoneEntry.log
			feed, group = resolveFeedGroup(zoneEntry.index, containers.feedGroupIndexDB)
			groupOwner, groupOrigin = blockGroupFields(zoneEntry, group)
			bType = "TLD"
			bEval = matchedQ
			blockBand = blockEntryBand(zoneEntry)
		}
	}

	// The settings judge a name that no list holds, and on the numeric path also one that only a feed's list holds (issue #5943).
	if !isFound || cfg.importantRules && blockBand < PRIO_SETTING_BLOCK {
		setting, reported := blockOfSetting(qName, tld, cfg, containers)
		if !isFound { // an alert is only for a name that no exact or wildcard entry holds
			alert = reported
		}
		if setting != nil {
			isFound, blockBand = true, PRIO_SETTING_BLOCK
			feed, group, groupOwner, groupOrigin = setting.feed, setting.group, setting.group, "builtin"
			bType, bEval = "Python", setting.bEval
			if isCname {
				bEval = qName // Alerts actions need the full CNAME target.
			}
			logType = cfg.builtinLogFlag // issue #3291: built-ins inherit the global mechanism
		}
	}

	if !isFound && qName != "" {
		// User block-regex first, then the feed list. Each match is TIMED; a pattern over the warn ceiling logs once,
		// and so does a list over it in total. A slow measurement is reported and never acted on.
		for _, l := range [2]struct {
			db             *regexDB
			loaded, isUser bool
		}{{containers.userRegexDB, cfg.userRegexDB, true}, {containers.regexDB, cfg.regexDB, false}} {
			if !l.loaded {
				continue
			}
			scan := newRegexScan(cfg.regex, "DNSBL_Regex", l.isUser)
			if name, rule := firstRegexMatch(l.db, qName, &scan); rule != nil {
				isFound = true
				feed = name
				logType, group = rule.report(cfg.builtinLogFlag)
				blockBand = rule.band
				groupOwner = rule.groupOwner
				groupOrigin = rule.groupOrigin
				bEval = qName
				break
			}
		}
	}

	var permitBand int
	var permit string
	if cfg.policyID != "" || cfg.merged {
		permits := layerPermit
		if cfg.policyID == "" { // of Baseline, the last layer, only what the user permits can change what one before it says
			permits = userPermit
		}
		permitBand, permit = permits(qName, cfg, containers)
	}

	// Resolution stratum. FAST PATH (important_rules False): the historical "a block is found, then an allow overrides
	// it": whiteDB checked as a plain override. The numeric band resolution is the important_rules branch, reached
	// once a rule that needs it is loaded (build) or a Group Policy is.
	if isFound {
		if !cfg.importantRules {
			if cfg.whiteDB {
				allow.takeWhite(qName, containers)
				if allow.band == 0 && isCname {
					allow.takeWhite(qNameOriginal, containers)
				}
				inWhitelist = allow.band > 0
			}
		} else {
			// NUMERIC path: decide() resolves by the HIGHEST matching block band vs the highest matching allow
			// band, so augment the first-discovered block's band with a full scan over every matching block. When a
			// STRICTLY higher band wins, re-attribute feed/group/log_type/b_type/b_eval to that entry (issue #47): the
			// band decides priority, but reporting AND the response shape must follow the rule that actually won. A tie
			// keeps the discovered attribution, also against another entry of the same band.
			scanBand, scanMeta := scanBlockBand(qName, cfg, containers.dataDB, containers.zoneDB, containers.regexDB, containers.userRegexDB)
			if scanMeta != nil && scanBand > blockBand {
				blockBand = scanBand
				if scanMeta.kind == "regex" {
					feed = scanMeta.key
					logType, group = scanMeta.regex.report(cfg.builtinLogFlag)
					groupOwner = scanMeta.regex.groupOwner
					groupOrigin = scanMeta.regex.groupOrigin
					bType = "Python"
					bEval = qName
				} else {
					entry := scanMeta.block
					logType = entry.log
					feed, group = resolveFeedGroup(entry.index, containers.feedGroupIndexDB)
					groupOwner, groupOrigin = blockGroupFields(entry, group)
					if scanMeta.kind == "zone" {
						bType = "TLD"
						bEval = scanMeta.matched
					} else { // data
						bType = "DNSBL"
						bEval = qName
					}
				}
			}
			allow = resolveNumericAllow(qName, qNameOriginal, isCname, cfg, containers, blockBand)
			inWhitelist = allow.band >= blockBand
			if !inWhitelist && cfg.policyID != "" {
				allow = allowRule{band: permitBand, rule: permit}
				inWhitelist = permitBand >= blockBand
				if !inWhitelist && isCname { // a Permit of the administrator for the name asked covers its aliases, as the whitelist's does
					allow.band, allow.rule = layerPermit(qNameOriginal, cfg, containers)
					inWhitelist = allow.band > PRIO_SETTING_BLOCK
				}
			}
		}
		if inWhitelist && lock != "" {
			inWhitelist, temporary = false, "lock" // a temporary lock beats every allow until its expiry (issue #1508)
		}
	}

	if permitBand < max(blockBand, 1) {
		permit = ""
	}
	if permit != "" && locked {
		permit, temporary = "", "lock"
	}
	if !inWhitelist {
		allow = allowRule{}
	} else if permit == "" && allow.unlock {
		temporary = "unlock"
	}

	if alert != nil {
		alert.policyID = cfg.policyID
	}
	if isFound && !inWhitelist {
		nxdomain = logType == "3" || logType == "4"

		if isCname {
			bType += "_CNAME"
		}
	}

	band := 0
	switch {
	case isFound && !inWhitelist:
		band = blockBand
	case permit != "":
		band = permitBand
	}

	return &dnsblDecision{
		band:         band,
		blockBand:    blockBand,
		isFound:      isFound,
		inWhitelist:  inWhitelist,
		nullBlocking: nullBlocking,
		nxdomain:     nxdomain,
		logType:      logType,
		bType:        bType,
		pType:        pType,
		feed:         feed,
		group:        group,
		bEval:        bEval,
		idnAlert:     alert,
		groupOwner:   groupOwner,
		groupOrigin:  groupOrigin,
		permit:       permit,
		allow:        allow,
		temporary:    temporary,
		lock:         lock,
		policyID:     cfg.policyID,
	}
}

// onlyExactEntryBlocks reports whether an exact-match entry lists qName and nothing else matches it. The names below such
// a name are not listed, and a client that validates them needs its DS and DNSKEY. Discovery stops at the exact entry, so
// the name is evaluated again without those entries.
func onlyExactEntryBlocks(qName, tld string, snap *snapshot, cfg evaluateConfig) bool {
	entry := cfg.dataEntry(qName, snap.dataDB)
	if entry == nil || entry.regex {
		return false
	}
	cfg.dataDB = false
	return !evaluateDomain(qName, qName, tld, false, cfg, snap.containers()).isFound
}

// evaluateCfg is operate()'s per-query cfg assembly (ADR-65), kept in one place so operate and the query channel
// cannot drift.
//
// ADR-10: the presence gates and importantRules come from snap, the snapshot the query captured, and every other key
// from the settings that snapshot carries; never from m.pfb, which a background swap does not refresh. Reading the
// gates from m.pfb would freeze them at the last restart's state, so a swap that introduced a NEW stratum would leave
// its gate false and the newly swapped block would never apply.
func (m *pfbUnbound) evaluateCfg(snap *snapshot) evaluateConfig {
	settings := snap.settings
	tldAllowList := snap.tldAllowRoots
	if !snap.hasTldAllowRoots {
		tldAllowList = selectedTldRoots(settings.tldAllowList)
	}
	data, zone, spared, white, _ := snap.hashes.counts()
	return evaluateConfig{
		dataDB:                      len(snap.dataDB)+len(snap.top1mSpared)+data+spared > 0,
		zoneDB:                      len(snap.zoneDB)+zone > 0,
		tldAllow:                    settings.tldAllow,
		tldAllowList:                tldAllowList,
		idnMode:                     settings.idnMode,
		pythonIdnBlockMalicious:     settings.pythonIdnBlockMalicious,
		pythonIdnEscalateSuspicious: settings.pythonIdnEscalateSuspicious,
		regexDB:                     snap.regexDB.len() > 0,
		whiteDB:                     len(snap.whiteDB)+white > 0,
		allowRegexDB:                snap.allowRegexDB.len() > 0,
		userRegexDB:                 snap.userRegexDB.len() > 0,
		userAllowRegexDB:            snap.userAllowRegexDB.len() > 0,
		importantRules:              snap.importantRules || snap.policyID != "", // the plain path has no bands to set a Permit of its own against
		policyID:                    snap.policyID,
		top1mSpared:                 snap.top1mSpared,
		hashes:                      snap.hashes,
		builtinLogFlag:              snap.builtinLogFlag,
		regex:                       m.regexRuntime,
	}
}

// getTld is the TLD of the query: the last label before the root, of the qname list or, where that is unreadable, of the printed name,
// lowercased (RFC 4343: DNS names compare case-insensitively, but Unbound's qname_list keeps the client's wire case,
// e.g. dns0x20, while tld_allow_list is stored lowercase, #720).
func getTld(qstate *moduleQstate) string {
	tld := ""
	if qstate != nil {
		// A label that is not UTF-8 makes the whole list unreadable; the printed name still ends in the TLD (issue #5945). Not
		// logged: a row per query would grow the log.
		if labels, err := qstate.qinfo.qnameList(); err != nil {
			tld = pysem.Lower(lastLabel(strings.TrimRight(qstate.qinfo.qnameStr, ".")))
		} else if len(labels) > 1 {
			tld = pysem.Lower(labels[len(labels)-2])
		}
	}
	return tld
}

// getTldFromName is the TLD get_tld reads from the qname list, derived from a name string: for a CNAME target
// evaluated mid-chain, whose TLD differs from the original query's. Qname_list carries the trailing root label, so
// qname_list[-2] is the TLD; from a string the equivalent is the LAST label of the dot-split name (#706), lowercased
// like get_tld (#720).
func getTldFromName(qName string) string {
	name := strings.TrimRight(qName, ".")
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return ""
	}
	return pysem.Lower(name[i+1:])
}
