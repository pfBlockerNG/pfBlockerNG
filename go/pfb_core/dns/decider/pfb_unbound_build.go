// Go translation of src/usr/local/pkg/pfblockerng/pfb_unbound.py, the DNSBL build: _load_user_regex_entries
// (1491-1525); _RefusalLog, _dnsbl_compile_regex_rules and _dnsbl_compile_user_regex (5801-5930); build (5933-6306);
// the manifest layer, _dnsbl_path_within_base .. dnsbl_build_from_manifest (6309-6664); the reject tally's rows, which Core's
// GetDNSStatus reports in place of dnsbl_emit_reject_stats' file (#4459).
//
// Python's manifest and config dicts become typed values: the manifest document is validated as the JSON it is
// (dnsblValidateManifestRaws), then read through buildManifest / buildConfig. buildConfig's zero value is not an empty
// Python config dict (psl_wildcard_enabled and psl_include_private default to True there): start from newBuildConfig.
// Python's `isinstance(psl_rules, PslRules)` guard in build() is the type system here.
//
// A Python generator that can raise mid-stream (the feed line readers, the TOP1M sidecar) is an iter.Seq2[string,
// error]: the error is the one a Python consumer would see raised from its for-loop.
package decider

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// ---------------------------------------------------------------------------------------------------------------
// stdlib emulation shared by the readers below

// decodeReplace is bytes.decode("utf-8", errors="replace"): each maximal invalid subpart (the longest prefix of a
// well-formed sequence) becomes one U+FFFD. Go's range-over-string replaces every invalid byte on its own, so a
// truncated three-byte sequence would give two.
func decodeReplace(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var out strings.Builder
	out.Grow(len(data))
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r != utf8.RuneError || size > 1 {
			out.Write(data[:size])
			data = data[size:]
			continue
		}
		out.WriteString("\uFFFD")
		data = data[invalidSubpartLen(data):]
	}
	return out.String()
}

// invalidSubpartLen is the length of the maximal invalid subpart at the start of data, whose first rune is invalid.
func invalidSubpartLen(data []byte) int {
	lo, hi := byte(0x80), byte(0xBF) // range of the second byte
	var need int                     // bytes of the sequence, lead byte included
	switch b := data[0]; {
	case b >= 0xC2 && b <= 0xDF:
		need = 2
	case b == 0xE0:
		need, lo = 3, 0xA0
	case b >= 0xE1 && b <= 0xEC, b == 0xEE, b == 0xEF:
		need = 3
	case b == 0xED:
		need, hi = 3, 0x9F
	case b == 0xF0:
		need, lo = 4, 0x90
	case b >= 0xF1 && b <= 0xF3:
		need = 4
	case b == 0xF4:
		need, hi = 4, 0x8F
	default:
		return 1
	}
	n := 1
	for n < need && n < len(data) {
		if b := data[n]; b < lo || b > hi {
			break
		}
		n++
		lo, hi = 0x80, 0xBF
	}
	return n
}

// pyOSError is str(OSError): "[Errno 2] No such file or directory: 'path'". An empty filename is an OSError that carries
// none, as the ones raised by read(2) do: "[Errno 5] Input/output error".
// shortcut: the text is Go's errno table with its first letter capitalised, which is libc's strerror for the errnos a
// path can raise; it only shapes the logged and ledger message.
func pyOSError(err error, filename string) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err.Error()
	}
	text := errno.Error()
	if text != "" {
		text = strings.ToUpper(text[:1]) + text[1:]
	}
	if filename == "" {
		return fmt.Sprintf("[Errno %d] %s", int(errno), text)
	}
	return fmt.Sprintf("[Errno %d] %s: %s", int(errno), text, pysem.Repr(filename))
}

// lineSeq is the Python list a caller hands build() as an iterable of lines.
func lineSeq(lines []string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		for _, line := range lines {
			if !yield(line, nil) {
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// _load_user_regex_entries (1491-1525)

// userRegexEntry is one (name, pattern) row of the admin's regular expressions.
type userRegexEntry struct{ name, pattern string }

// loadUserRegexEntries is the rows of a text of regular expressions, a pattern to a line: its description, if it has one, names it.
func loadUserRegexEntries(text string) []userRegexEntry {
	var entries []userRegexEntry
	names := map[string]struct{}{}
	rowNumber := 0
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
		line = pyStrip(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rowNumber++
		pattern, description := regexrules.SplitRegexLine(line)
		pattern = strings.TrimRightFunc(pattern, pysem.IsSpace)
		if pattern == "" {
			continue
		}
		var name string
		if description != nil {
			label, _ := regexrules.SplitRegexLine(*description)
			var word strings.Builder
			for _, r := range strings.ReplaceAll(pyStrip(label), " ", "_") {
				if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
					word.WriteRune(r)
				}
			}
			name = word.String()
		} else {
			name = fmt.Sprintf("Regex_%d", rowNumber)
		}
		name = pysem.Lower(name)
		for _, taken := names[name]; taken; _, taken = names[name] { // the new name may be another's description
			name = fmt.Sprintf("%s_%d", name, rowNumber)
		}
		names[name] = struct{}{}
		entries = append(entries, userRegexEntry{name, pattern})
	}
	return entries
}

// sourceRegexEntries is the patterns of a Custom Source of regular expressions, whose rows are led by their number (issue #6162).
func sourceRegexEntries(rows []string) []userRegexEntry {
	lines := make([]string, len(rows))
	for i, row := range rows {
		_, lines[i], _ = strings.Cut(row, " ")
		// A description without a letter or digit that a name can have makes no name: the number does.
		if pattern, description := regexrules.SplitRegexLine(lines[i]); description != nil {
			label, _ := regexrules.SplitRegexLine(*description)
			if !strings.ContainsFunc(label, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' }) {
				lines[i] = pattern
			}
		}
	}
	return loadUserRegexEntries(strings.Join(lines, "\n"))
}

// ---------------------------------------------------------------------------------------------------------------
// _RefusalLog, _dnsbl_compile_regex_rules, _dnsbl_compile_user_regex (5801-5930)

// refusalLog holds the refusal lines of one regex list: the first REGEX_REFUSAL_LOG_MAX are written, the rest are
// counted into the one summary line summarize writes.
type refusalLog struct{ logged, suppressed int }

func (l *refusalLog) write(line string) {
	if l.logged < REGEX_REFUSAL_LOG_MAX {
		l.logged++
		pyStderr(line + "\n")
	} else {
		l.suppressed++
	}
}

func (l *refusalLog) summarize(kind string) {
	if l.suppressed > 0 {
		pyStderr(fmt.Sprintf("[pfBlockerNG]: %d more refused %s regex rules not logged\n", l.suppressed, kind))
	}
}

// compileRegexText is regexrules.Compile: a pattern is served when RE2 compiles it (#4322). It is a variable so a test can
// make compilation fail.
var compileRegexText = regexrules.Compile

// dnsblCompileRegexRules compiles one list of irreducible regexRule into the live regex-DB shape, the rules with an asterisk too, and returns
// it with the count of patterns that compiled. A pattern regexrules.Compile refuses (empty, over the opt-in length cap, or refused
// by RE2) is logged and skipped, never aborting the build.
func dnsblCompileRegexRules(regexRules []regexRule, staticCap bool) (*regexDB, int) {
	db := &regexDB{}
	admitted := 0
	log := &refusalLog{}
	kind := ""
	for index, rule := range regexRules {
		if rule.mask != nil {
			name := orDefault(rule.feed, "DNSBL") + "#" + strings.TrimPrefix(rule.pattern, "||")
			if len(rule.denyAllow) > 0 {
				name = fmt.Sprintf("%s#conditional-%d", orDefault(rule.feed, "DNSBL"), index)
			}
			if held, ok := db.get(name); !ok || held.band < rule.band {
				db.set(name, &regexEntry{mask: rule.mask, denyAllow: rule.denyAllow, important: rule.important, band: rule.band, groupOwner: rule.group, groupOrigin: "custom",
					log: orDefault(rule.log, "0")})
			}
			continue
		}
		kind = rule.kind
		compiled, err := compileRegexText(rule.pattern, staticCap)
		if err != nil {
			log.write(fmt.Sprintf("[pfBlockerNG]: dropping %s regex feed [ %s ] pattern [ %s ] (%v)",
				rule.kind, rule.feed, regexrules.Excerpt(rule.pattern), err))
			continue
		}
		// Key by feed + a per-build sequence so identical patterns from different feeds (or the same feed) do not
		// collide and each keeps its own warn rate-limit (P7).
		feed := rule.feed
		if feed == "" {
			feed = "DNSBL"
		}
		db.set(fmt.Sprintf("%s#%d", feed, admitted), &regexEntry{
			re:          compiled,
			denyAllow:   rule.denyAllow,
			important:   rule.important,
			band:        rule.band,
			groupOwner:  rule.group,
			groupOrigin: "custom",
		})
		admitted++
	}
	log.summarize(kind)
	return db, admitted
}

// dnsblCompileUserRegex compiles the admin's typed regular expressions; the caller says whose they are and how they rank. A row
// regexrules.Compile refuses (with the opt-in length cap regexCap) is skipped and logged by excerpt with its 1-based row
// number.
func dnsblCompileUserRegex(entries []userRegexEntry, regexCap bool) *regexDB {
	db := &regexDB{}
	log := &refusalLog{}
	for index, entry := range entries {
		rowCount := index + 1
		compiled, err := compileRegexText(entry.pattern, regexCap)
		if err != nil {
			log.write(fmt.Sprintf("[pfBlockerNG]: dropping user regex [ %s ] pattern [ %s ] on line #%d (%v)",
				entry.name, regexrules.Excerpt(entry.pattern), rowCount, err))
			continue
		}
		db.set(entry.name, &regexEntry{re: compiled})
	}
	log.summarize("user")
	return db
}

// ---------------------------------------------------------------------------------------------------------------
// build (5933-6306)

// manifestFeed is one row of the manifest's "feeds": the per-feed boundary mapping a raw feed file to its feed,
// group and log flag. mode and provenance are "" when the row leaves them out.
type manifestFeed struct {
	raw, feed, group, logFlag string
	mode, provenance          string
	content                   string // of a Custom Source: "regex" or "tlds", "" for domains and rules
	top1m                     bool   // the Group's "TOP1M Whitelist" box (issue #3648); Python reads `row.get("top1m") is True`
}

type buildManifest struct{ feeds []manifestFeed }

// buildConfig is build()'s config dict.
type buildConfig struct {
	pslRules             pslRules // the zero value is Python's PslRules()
	pslWildcardEnabled   bool
	pslIncludePrivate    bool
	pslFeedPrivatePolicy string
	pslFeedIcannPolicy   string
	tldWildcardExclusion []string
	userUnlock           []string // only tests fill it
	regexCap             bool
	builtinLogFlag       string
	dataHint             int
	zoneHint             int
	whiteHint            int
	top1mHint            int
}

// newBuildConfig is the config a Python caller gets from `{}`: every config.get default applied.
func newBuildConfig() buildConfig {
	return buildConfig{
		pslWildcardEnabled:   true,
		pslIncludePrivate:    true,
		pslFeedPrivatePolicy: "honor",
		pslFeedIcannPolicy:   "honor",
		builtinLogFlag:       "0",
	}
}

// lineReader yields the raw lines for a feed's `raw` reference, injected so build() stays free of filesystem coupling. It must yield the same
// lines each time: build() reads a row with Adblock rules twice.
type lineReader func(raw string) iter.Seq2[string, error]

// dnsblTop1mNames is the TOP1M list as validated canonical bare domains; retired comma-framed records and invalid
// domains are rejected by normalise() and not tallied. It also returns the error the line source raised.
func dnsblTop1mNames(lines iter.Seq2[string, error]) (map[string]struct{}, error) {
	return dnsblTop1mNamesHint(lines, 0)
}

func dnsblTop1mNamesHint(lines iter.Seq2[string, error], hint int) (map[string]struct{}, error) {
	names := make(map[string]struct{}, hint)
	for line, err := range lines {
		if err != nil {
			return nil, err
		}
		if domain, ok := normalise(line); ok {
			names[domain] = struct{}{}
		}
	}
	return names, nil
}

// build is the pure, reentrant DNSBL build: raw feeds + config -> matcher structure-set. It returns a fresh
// buildResult and mutates no global; it performs no dedup, no subdomain collapse and no build-time whitelist removal.
// The error is what a Python line_reader or top1m_lines raises.
func build(manifest buildManifest, config buildConfig, lineReader lineReader, top1mEnabled bool, top1mLines iter.Seq2[string, error]) (*buildResult, error) {
	// issue #3050: dot-stripped ONCE here; every consumer below reads these as-is.
	exclusion := map[string]struct{}{}
	for _, e := range config.tldWildcardExclusion {
		exclusion[strings.Trim(e, ".")] = struct{}{}
	}

	staticCap := config.regexCap

	psl := config.pslRules
	pslClassification := psl
	if !config.pslWildcardEnabled {
		pslClassification = pslRules{}
	}
	// issue #2371: feed-at-suffix policy, keyed off the RAW psl rules (never the wildcard-gated classification
	// rules) -- ABP zones exist independently of Wildcard Blocking (#1255).
	pslFeedPrivatePolicy := config.pslFeedPrivatePolicy
	pslFeedIcannPolicy := config.pslFeedIcannPolicy
	pslFeedPolicyActive := pslFeedPrivatePolicy != "honor" || pslFeedIcannPolicy != "honor"
	suffixPolicy := func(name string) string {
		if policy := dnsblSuffixFeedPolicy(name, psl, pslFeedPrivatePolicy, pslFeedIcannPolicy); policy != nil {
			return *policy
		}
		return ""
	}

	dataDB := make(map[string]*blockEntry, config.dataHint)
	top1mSpared := map[string]*blockEntry{}
	zoneDB := make(map[string]*blockEntry, config.zoneHint)
	feedGroupIndexDB := map[int]feedGroup{}
	feedGroupDB := map[feedGroup]int{}
	nextIndex := 0
	// ADR-48 (issue #789): the per-entry reject tally this build accumulates.
	rejects := rejectTally{}
	var top1m map[string]struct{}
	if top1mEnabled {
		var err error
		if top1m, err = dnsblTop1mNamesHint(top1mLines, config.top1mHint); err != nil {
			return nil, err
		}
	}
	top1mRows := map[feedGroup]struct{}{}
	if len(top1m) > 0 {
		for _, row := range manifest.feeds {
			if row.top1m {
				top1mRows[feedGroup{row.feed, row.group}] = struct{}{}
			}
		}
	}
	// issue #4294: feed/group index -> its first manifest row; an entry of no row comes last.
	firstRow := map[feedGroup]int{}
	for position, row := range manifest.feeds {
		key := feedGroup{row.feed, row.group}
		if _, ok := firstRow[key]; !ok {
			firstRow[key] = position
		}
	}
	var indexRow []int

	indexFor := func(feed, group string) int {
		key := feedGroup{feed, group}
		idx, ok := feedGroupDB[key]
		if !ok {
			idx = nextIndex
			feedGroupDB[key] = idx
			feedGroupIndexDB[idx] = key
			row, ok := firstRow[key]
			if !ok {
				row = len(manifest.feeds)
			}
			indexRow = append(indexRow, row)
			nextIndex++
		}
		return idx
	}

	// issue #4294: the higher band wins a key and, within a band, the row the manifest lists first.
	outranks := func(held, entry *blockEntry) bool {
		if held.band != entry.band {
			return held.band > entry.band
		}
		return indexRow[held.index] < indexRow[entry.index]
	}

	// share is the one payload that every name with an equal one holds (issue #6776), so no payload may be changed. Its key has
	// every field the build sets but top1m, which is one set for the whole build: hasTop1m stands for it.
	type payloadKey struct {
		log                                        string
		index, band                                int
		important, hasTop1m, subdomainsOnly, regex bool
		denyAllow                                  string
		top1mFallback, apex                        *blockEntry // shared ones themselves
	}
	payloads := map[payloadKey]*blockEntry{}
	share := func(e blockEntry) *blockEntry {
		key := payloadKey{e.log, e.index, e.band, e.important, e.hasTop1m, e.subdomainsOnly, e.regex, strings.Join(e.denyAllow, "|"), e.top1mFallback, e.apex}
		held := payloads[key]
		if held == nil {
			kept := e // the parameter itself would be allocated on every call
			held = &kept
			payloads[key] = held
		}
		return held
	}

	// addExact adds an exact entry. A regex mark sticks to the key, whichever entry wins. top1mSpared keeps what blocks
	// a name with TOP1M off where that is not the dataDB entry.
	addExact := func(key string, entry *blockEntry, filtered bool) {
		held, first := dataDB[key], top1mSpared[key]
		if first == nil {
			first = held
		}
		regex := entry.regex || first != nil && first.regex
		if first == nil || !outranks(first, entry) {
			first = entry
		}
		if !filtered || !top1mListed(key, top1m) {
			if held != nil {
				mark := entry.regex || held.regex
				if outranks(held, entry) {
					entry = held
				}
				if entry.regex != mark {
					marked := *entry
					marked.regex = mark
					entry = share(marked)
				}
			}
			dataDB[key], held = entry, entry
		}
		if held != nil && held.index == first.index && held.band == first.band && held.regex == regex {
			delete(top1mSpared, key)
			return
		}
		spared := *first
		spared.regex = regex
		top1mSpared[key] = share(spared)
	}

	importantRules := false // whether evaluate compares the bands of what matches a name
	// zoneRanked holds the zone keys that need more than one entry, lowest rank first: a '.host^' or TOP1M-filtered
	// winner leaves names to the next one. Linked once every row is in.
	zoneRanked := map[string][]*blockEntry{}
	conditionalZones := map[string][]*blockEntry{}
	covers := func(high, low *blockEntry) bool {
		return (!high.subdomainsOnly || low.subdomainsOnly) && (!high.hasTop1m || low.hasTop1m)
	}
	addZone := func(key string, entry *blockEntry, filtered bool) {
		if entry.band == PRIO_USER_BLOCK {
			importantRules = true // else a feed's narrower entry would answer first (issue #6264)
		}
		if filtered {
			// Every filtered zone shares one immutable name set, retained by the snapshot.
			zone := *entry
			zone.top1m, zone.hasTop1m = top1m, true
			entry = share(zone)
		}
		if len(entry.denyAllow) > 0 {
			conditionalZones[key] = append(conditionalZones[key], entry)
			return
		}
		ranked := zoneRanked[key]
		if ranked == nil {
			held := zoneDB[key]
			if held == nil {
				zoneDB[key] = entry
				return
			}
			ranked = []*blockEntry{held}
		}
		at := len(ranked)
		for at > 0 && outranks(ranked[at-1], entry) {
			at--
		}
		if slices.ContainsFunc(ranked[at:], func(high *blockEntry) bool { return covers(high, entry) }) {
			return
		}
		lower := slices.DeleteFunc(slices.Clone(ranked[:at]), func(low *blockEntry) bool { return covers(entry, low) })
		if len(lower) == 0 && at == len(ranked) {
			delete(zoneRanked, key)
			zoneDB[key] = entry
			return
		}
		zoneRanked[key] = slices.Concat(lower, []*blockEntry{entry}, ranked[at:])
	}

	// ADR-06 (#51): the temporary per-alert Unlock store loads into whiteDB as a sovereign user allow.
	whiteDB := dnsblNormaliseWhitelist(config.userUnlock, rejects, "user-unlock")
	if config.whiteHint > len(whiteDB) {
		sized := make(map[string]whiteEntry, len(whiteDB)+config.whiteHint)
		maps.Copy(sized, whiteDB)
		whiteDB = sized
	}

	// ADR-07: an ABP-shaped line is routed by the per-line capture guard to the typed Rule stream (Stage A, parse_abp)
	// and reconciled (Stage B); every other line keeps the ADR-06 lite parse() -> block-only path. The rules are read after all other
	// lines, one at a time, so only those that stay regexes are held in a list (issue #6776). This pass keeps the rows that have rules, and what
	// the feeds' $badfilter rules take out, as pruneBadfilter does.
	type abpRow struct {
		manifestFeed
		permits []rule // the regex rules of a Custom Source on Permit, which this pass has parsed
	}
	var abpRows []abpRow
	badfilters := map[kindSignature]struct{}{}

	// allowAtSuffix applies the feed-at-suffix policy to a feed's allow of domain (issue #6003): 'ignore' drops it (keep is false), 'apex' narrows
	// it to the exact name; both are tallied. It returns whether the allow still covers the names below domain.
	allowAtSuffix := func(domain string, wildcard bool, feed, group string) (covers, keep bool) {
		if !pslFeedPolicyActive {
			return wildcard, true
		}
		switch policy := suffixPolicy(domain); {
		case policy == "ignore":
			tallyReject(rejects, feed, group, "suffix_drop")
			return false, false
		case policy == "apex" && wildcard:
			tallyReject(rejects, feed, group, "suffix_demote")
			return false, true
		}
		return wildcard, true
	}

	sourceBlocks, sourceAllows := &regexDB{}, &regexDB{} // the regular expressions of Custom Sources
	for _, feedRow := range manifest.feeds {
		feed := feedRow.feed
		group := feedRow.group
		logFlag := feedRow.logFlag
		// issue #6162: a Custom Source of regular expressions or TLDs is the user's own block, or allow, as one of domains is.
		if feedRow.content != "" {
			var rows []string
			for row, err := range lineReader(feedRow.raw) {
				if err != nil {
					return nil, err
				}
				rows = append(rows, row)
			}
			permits := feedRow.mode == "permit"
			if feedRow.content == "regex" {
				db, band := sourceBlocks, PRIO_USER_BLOCK
				if permits {
					db, band = sourceAllows, PRIO_USER_ALLOW
					importantRules = importantRules || len(rows) > 0 // the plain path reads no permit regex
				}
				for name, entry := range dnsblCompileUserRegex(sourceRegexEntries(rows), staticCap).items() {
					if _, taken := db.get(feed + "#" + name); taken { // the first group of a shared source answers: outranks
						continue
					}
					entry.band, entry.groupOwner, entry.groupOrigin, entry.log = band, group, "custom", orDefault(logFlag, "0")
					db.set(feed+"#"+name, entry)
				}
				continue
			}
			for _, tld := range rows { // whole, whether it is a public suffix or not
				idx := indexFor(feed, group)
				if permits {
					whiteAdd(whiteDB, tld, whiteEntry{wildcard: true, important: true, band: PRIO_USER_ALLOW, hasBand: true, index: idx, hasIndex: true})
				} else {
					addZone(tld, share(blockEntry{log: logFlag, index: idx, band: PRIO_USER_BLOCK}), false)
				}
			}
			continue
		}
		// ADR-31: permit-mode feeds -- every host line is a band-2 wildcard allow, but at a public suffix (allowAtSuffix). One of a Custom
		// Source is the user's own allow (issue #6119): it counts at a suffix too.
		if feedRow.mode == "permit" {
			band, user := PRIO_FEED_ALLOW, feedRow.provenance == "user"
			if user {
				band = PRIO_USER_ALLOW
			}
			var permits []rule
			for rawLine, err := range lineReader(feedRow.raw) {
				if err != nil {
					return nil, err
				}
				// Skip ABP/comment control lines -- in a permit feed every plain host is an allow; ABP directives are
				// ignored (v1), but ||host^ and /regex/ in a Custom Source, which allow what they block on Deny. The skip set matches
				// the plain-block loop's broadened capture below (ADR-62 delta D4).
				stripped := pyStrip(rawLine)
				if stripped == "" || strings.HasPrefix(stripped, "!") || strings.HasPrefix(stripped, "[") {
					continue
				}
				var domain, bucket string
				wildcard := true
				if dnsblIsAbpRuleLine(stripped) {
					if !user {
						continue
					}
					r := parseAbp(stripped, RULE_PROV_USER, feed, group, logFlag, rejects)
					if r == nil || r.badfilter {
						continue
					}
					if r.target != RULE_TARGET_DOMAIN || len(r.denyAllow) > 0 {
						r.kind = DNSBL_KIND_ALLOW
						permits = append(permits, *r)
						continue
					}
					domain, wildcard = r.keyOrPattern, r.wildcard
				} else if entry, ok := parseEntry(stripped); !ok {
					continue
				} else if user {
					domain, wildcard, bucket = whitelistLine(stripped)
				} else {
					domain, bucket = normaliseVerdict(entry.value, false)
				}
				if domain == "" {
					if bucket != "" {
						tallyReject(rejects, feed, group, bucket)
					}
					continue
				}
				// Insert the allow into whiteDB: a wildcard (@@||host^ shape), or exact where allowAtSuffix narrowed it. One that is there and
				// gives the names below as strong an allow already covers all that this one does.
				if !user {
					var keep bool
					if wildcard, keep = allowAtSuffix(domain, true, feed, group); !keep {
						continue
					}
				}
				idx := indexFor(feed, group)
				newEntry := whiteEntry{wildcard: wildcard, important: user, band: band, hasBand: true, index: idx, hasIndex: true}
				if existing, found := whiteDB[domain]; !found || whiteEntryBelowBand(existing) < band {
					whiteAdd(whiteDB, domain, newEntry)
					importantRules = importantRules || !user // ADR-31 §2.2.3: a higher-band block still wins over a permit feed, and none over the user's
				}
			}
			if len(permits) > 0 {
				abpRows = append(abpRows, abpRow{feedRow, permits})
			}
			continue
		}
		// ADR-07: a DNSBL Group Custom_List (provenance='user') is USER-curated -> SOVEREIGN over feeds: its blocks
		// carry the user-block band, which beats any feed allow; only the whitelist wins. A downloaded feed
		// stays band 1.
		provenance := RULE_PROV_FEED
		if feedRow.provenance == "user" {
			provenance = RULE_PROV_USER
		}
		blockBand := PRIO_FEED_BLOCK
		if provenance == RULE_PROV_USER {
			blockBand = PRIO_USER_BLOCK
		}
		_, filtered := top1mRows[feedGroup{feed, group}]
		hasRules := false
		for rawLine, err := range lineReader(feedRow.raw) {
			if err != nil {
				return nil, err
			}
			// ADR-62/#1083: per-line ABP detection -- a self-identifying ABP entry is invalid in every plain dialect, so
			// route it to the full parse_abp() Stage-A parser -> the Stage-B reconcile, below.
			stripped := pyStrip(rawLine)
			if dnsblIsAbpRuleLine(stripped) {
				hasRules = true
				if provenance == RULE_PROV_FEED && strings.Contains(stripped, "badfilter") {
					if r := parseAbp(stripped, provenance, feed, group, logFlag, nil); r != nil && r.badfilter {
						badfilters[kindSignature{r.kind, r.signature}] = struct{}{}
					}
				}
				continue
			}
			entry, ok := parseEntry(stripped)
			if !ok {
				continue
			}
			// In a Custom Source the leading dot alone says whether the subdomains are blocked too, not Wildcard Blocking (issue #6119).
			user := provenance == RULE_PROV_USER
			subtree := user && strings.HasPrefix(stripped, ".")
			domain, bucket := normaliseVerdict(entry.value, subtree)
			if domain == "" {
				if bucket != "" {
					tallyReject(rejects, feed, group, bucket)
				}
				continue
			}
			// Only BLOCK is produced by the lite path (ABP-ready seam; module header).
			if entry.kind != DNSBL_KIND_BLOCK {
				continue
			}
			// issue #2371: FEED entry AT a suffix boundary, judged against the FULL PSL: 'ignore' -> drop (tallied);
			// 'apex' -> any ZONE the classifier yields is demoted back to an exact apex DATA block (tallied).
			policy := ""
			if provenance == RULE_PROV_FEED && pslFeedPolicyActive {
				policy = suffixPolicy(domain)
				if policy == "ignore" {
					tallyReject(rejects, feed, group, "suffix_drop")
					continue
				}
			}
			idx := indexFor(feed, group)
			cls, key := DNSBL_CLASS_DATA, domain
			if subtree && !pslListed(domain, psl, config.pslIncludePrivate) { // one line never blocks all sites under a public suffix
				cls = DNSBL_CLASS_ZONE
			} else if !user {
				cls, key = tldWildcardClassify(domain, pslClassification, exclusion, config.pslIncludePrivate)
			}
			// Non-ABP block: band 1 (downloaded feed) or the user block (USER Custom_List); never $important (the plain path has no
			// $options grammar).
			payload := share(blockEntry{log: logFlag, index: idx, important: false, band: blockBand})
			if cls == DNSBL_CLASS_ZONE && policy == "apex" {
				tallyReject(rejects, feed, group, "suffix_demote")
				addExact(domain, payload, filtered)
			} else if cls == DNSBL_CLASS_ZONE {
				addZone(key, payload, filtered)
			} else {
				addExact(key, payload, filtered)
			}
		}
		if hasRules {
			abpRows = append(abpRows, abpRow{feedRow, nil})
		}
	}

	// ---- Stage-B reconcile + Stage-C emit for the ABP rule stream -------------- //
	regexDBOut := &regexDB{}
	allowRegexDB := &regexDB{}
	userRegexDB := &regexDB{}
	userAllowRegexDB := &regexDB{}
	regexCount := 0
	var feedBlock, userBlock, feedAllow, userAllow []regexRule
	appendPattern := func(rule regexRule) {
		list := &feedBlock
		if rule.provenance == RULE_PROV_USER {
			list = &userBlock
		}
		if rule.kind == DNSBL_KIND_ALLOW {
			list = &feedAllow
			if rule.provenance == RULE_PROV_USER {
				list = &userAllow
			}
		}
		*list = append(*list, rule)
	}
	emit := func(r rule) {
		result := reconcile([]rule{r}, nil, exclusion, rejects)
		importantRules = importantRules || result.importantRules

		// Domain blocks -> dataDB/zoneDB (carry band + $important). issue #2371: a FEED rule AT a suffix boundary is
		// dropped ('ignore') or demoted from ZONE to DATA at the SAME key ('apex', band/important/log preserved). A
		// '.host^' zone (issue #4284) has no exact form, so 'apex' drops it too ('suffix_drop').
		for _, b := range result.blockDomains {
			cls := b.cls
			if b.provenance == RULE_PROV_FEED && pslFeedPolicyActive {
				policy := suffixPolicy(b.key)
				if policy == "ignore" {
					tallyReject(rejects, orDefault(b.feed, "DNSBL"), orDefault(b.group, "DNSBL"), "suffix_drop")
					continue
				}
				if policy == "apex" && cls == DNSBL_CLASS_ZONE {
					if b.subdomainsOnly {
						// issue #4284: exact DATA would block only the apex '.host^' excludes.
						tallyReject(rejects, orDefault(b.feed, "DNSBL"), orDefault(b.group, "DNSBL"), "suffix_drop")
						continue
					}
					tallyReject(rejects, orDefault(b.feed, "DNSBL"), orDefault(b.group, "DNSBL"), "suffix_demote")
					cls = DNSBL_CLASS_DATA
				}
			}
			feed, group := orDefault(b.feed, "DNSBL"), orDefault(b.group, "DNSBL")
			_, filtered := top1mRows[feedGroup{feed, group}]
			if cls == DNSBL_CLASS_DATA && denyAllowExcludes(b.key, r.denyAllow) {
				continue
			}
			idx := indexFor(feed, group)
			// issue #3539: an unset ABP log is Null Blocking ("0"), never VIP.
			payload := blockEntry{log: orDefault(b.log, "0"), index: idx, important: b.important, band: b.band}
			if cls == DNSBL_CLASS_ZONE {
				payload.subdomainsOnly, payload.denyAllow = b.subdomainsOnly, r.denyAllow
				addZone(b.key, share(payload), filtered)
			} else {
				payload.regex = b.regex
				addExact(b.key, share(payload), filtered)
			}
		}

		// Domain allows (@@||domain^, @@|domain^| and reduced @@/re/) -> whiteDB. Allows of the same key
		// merge: none lowers the band of another, and an exact one (reduced @@/^d$/) takes no names below it from a wildcard one (@@||d^).
		for _, a := range result.allowDomains {
			suffixDemoted := false
			if a.provenance == RULE_PROV_FEED {
				wildcard, keep := allowAtSuffix(a.domain, a.wildcard, orDefault(a.feed, "DNSBL"), orDefault(a.group, "DNSBL"))
				if !keep {
					continue
				}
				suffixDemoted = a.wildcard && !wildcard
				a.wildcard = wildcard
			}
			if len(r.denyAllow) > 0 {
				if suffixDemoted && r.subdomainsOnly {
					continue
				}
				importantRules = true
				anchor := "|=" + a.domain
				if suffixDemoted || r.exactWWW || r.target == RULE_TARGET_REGEX && strings.HasPrefix(pysem.Lower(r.keyOrPattern), "^"+DNSBL_RX_WWW_OPT) {
					anchor = "|" + a.domain
				}
				if a.wildcard {
					anchor = "||" + a.domain
					if r.subdomainsOnly {
						anchor = "||." + a.domain
					}
				}
				appendPattern(regexRule{pattern: anchor, mask: newNameMask(anchor), denyAllow: r.denyAllow, kind: r.kind,
					band: a.band, important: a.important, provenance: a.provenance, feed: a.feed, group: a.group, log: r.log})
				continue
			}
			whiteAdd(whiteDB, a.domain, whiteEntry{wildcard: a.wildcard, important: a.important, band: a.band, hasBand: true})
		}

		for _, r := range result.blockRegexIrreducible {
			appendPattern(r)
		}
		for _, r := range result.allowRegexIrreducible {
			if r.provenance == RULE_PROV_FEED && r.mask != nil && pslFeedPolicyActive { // issue #6003
				if name, ok := r.mask.allBelow(); ok {
					if policy := suffixPolicy(name); policy == "ignore" || policy == "apex" {
						tallyReject(rejects, orDefault(r.feed, "DNSBL"), orDefault(r.group, "DNSBL"), "suffix_drop")
						continue
					}
				}
			}
			appendPattern(r)
		}
	}
	for _, feedRow := range abpRows {
		for _, r := range feedRow.permits {
			emit(r)
		}
		if feedRow.mode == "permit" {
			continue
		}
		provenance := RULE_PROV_FEED
		if feedRow.provenance == "user" {
			provenance = RULE_PROV_USER
		}
		for rawLine, err := range lineReader(feedRow.raw) {
			if err != nil {
				return nil, err
			}
			stripped := pyStrip(rawLine)
			if !dnsblIsAbpRuleLine(stripped) {
				continue
			}
			// parse_abp() returns None for anything it itself skips.
			r := parseAbp(stripped, provenance, feedRow.feed, feedRow.group, feedRow.logFlag, rejects)
			if r == nil || r.badfilter {
				continue
			}
			if _, bad := badfilters[kindSignature{r.kind, r.signature}]; provenance == RULE_PROV_USER || !bad {
				emit(*r)
			}
		}
	}
	if len(abpRows) > 0 {
		// Irreducible regex -> regexDB (feed block) / allowRegexDB (feed allow) and, for a user Custom_List row,
		// userRegexDB / userAllowRegexDB. Compile here; a broken pattern is logged + skipped.
		var feedBlockAdmitted, feedAllowAdmitted, userBlockAdmitted, userAllowAdmitted int
		regexDBOut, feedBlockAdmitted = dnsblCompileRegexRules(feedBlock, staticCap)
		allowRegexDB, feedAllowAdmitted = dnsblCompileRegexRules(feedAllow, staticCap)
		userRegexDB, userBlockAdmitted = dnsblCompileRegexRules(userBlock, staticCap)
		userAllowRegexDB, userAllowAdmitted = dnsblCompileRegexRules(userAllow, staticCap)
		regexCount = feedBlockAdmitted + feedAllowAdmitted + userBlockAdmitted + userAllowAdmitted
		// A loaded user regex needs the numeric precedence path: the fast path never reads the allow-regex lists, so a
		// user `@@/re/` could not override a plain feed block there.
		importantRules = importantRules || userRegexDB.len() > 0 || userAllowRegexDB.len() > 0
	}

	regexDBUpdate(sourceBlocks, userRegexDB) // a source of patterns is read before the patterns of a domain source, as the Regex List was
	userRegexDB = sourceBlocks
	regexDBUpdate(userAllowRegexDB, sourceAllows)

	// Distinct exclusions cannot use the ordinary incremental pruning. Rank once per affected anchor.
	for key, conditional := range conditionalZones {
		ranked := zoneRanked[key]
		if held := zoneDB[key]; len(ranked) == 0 && held != nil {
			ranked = append(ranked, held)
		}
		ranked = append(ranked, conditional...)
		slices.SortStableFunc(ranked, func(a, b *blockEntry) int {
			switch {
			case outranks(a, b):
				return 1
			case outranks(b, a):
				return -1
			default:
				return 0
			}
		})
		seen := map[*blockEntry]struct{}{}
		first := len(ranked)
		for _, entry := range slices.Backward(ranked) {
			if _, duplicate := seen[entry]; duplicate {
				continue
			}
			seen[entry] = struct{}{}
			first--
			ranked[first] = entry
			if !entry.subdomainsOnly && !entry.hasTop1m && len(entry.denyAllow) == 0 {
				break
			}
		}
		zoneRanked[key] = ranked[first:]
	}

	// Each entry leaves what it does not block to the next lower one: the names TOP1M lists (issue #3648), or the key
	// itself (issue #4284), or the exclusions on this rule.
	for key, ranked := range zoneRanked {
		low := ranked[0]
		for _, higher := range ranked[1:] {
			entry := *higher
			if entry.hasTop1m {
				entry.top1mFallback = low
			}
			if entry.subdomainsOnly || len(entry.denyAllow) > 0 {
				entry.apex = low
			}
			low = share(entry)
		}
		zoneDB[key] = low
	}

	result := newBuildResult()
	result.dataDB = dataDB
	result.zoneDB = zoneDB
	result.feedGroupIndexDB = feedGroupIndexDB
	result.whiteDB = whiteDB
	result.top1m, result.top1mSpared = top1m, top1mSpared
	result.counts = len(dataDB) + len(zoneDB)
	result.regexDB = regexDBOut
	result.allowRegexDB = allowRegexDB
	result.userRegexDB = userRegexDB
	result.userAllowRegexDB = userAllowRegexDB
	result.importantRules = importantRules
	result.regexCount = regexCount
	result.rejects = rejects
	result.pslRules = psl
	result.builtinLogFlag = config.builtinLogFlag
	return result, nil
}

// orDefault is Python's `value or default` for a str.
func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// dnsblGenerationError is _DnsblGenerationError: a manifest generation member is invalid or unreadable.
type dnsblGenerationError struct{ msg string }

func (e *dnsblGenerationError) Error() string { return e.msg }

func generationErrorf(format string, args ...any) error {
	return &dnsblGenerationError{fmt.Sprintf(format, args...)}
}

// RejectRow is one feed and group's per-entry reject tally (ADR-48, issue #789): "suffix_drop" and "suffix_demote" (issue
// #2371) are present only on a row that tallied one.
type RejectRow struct {
	Feed         string `json:"feed"`
	Group        string `json:"group"`
	Shape        int    `json:"shape"`
	WireCap      int    `json:"wire_cap"`
	SuffixDrop   int    `json:"suffix_drop,omitempty"`
	SuffixDemote int    `json:"suffix_demote,omitempty"`
}

// rejectRows is the tally as rows, one per (feed, group) with a NONZERO bucket, sorted by feed then group; never nil, so
// that "ran, zero rejects" reads as [] and not as no tally.
func rejectRows(rejects rejectTally) []RejectRow {
	keys := slices.SortedFunc(maps.Keys(rejects), func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	rows := []RejectRow{}
	for _, key := range keys {
		counts := rejects[key]
		row := RejectRow{Feed: key[0], Group: key[1], Shape: counts["shape"], WireCap: counts["wire_cap"],
			SuffixDrop: counts["suffix_drop"], SuffixDemote: counts["suffix_demote"]}
		if row.Shape != 0 || row.WireCap != 0 || row.SuffixDrop != 0 || row.SuffixDemote != 0 {
			rows = append(rows, row)
		}
	}
	return rows
}
