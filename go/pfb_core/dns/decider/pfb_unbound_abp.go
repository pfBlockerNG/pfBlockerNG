// Go translation of src/usr/local/pkg/pfblockerng/pfb_unbound.py lines 4425-4457 (entry kinds, rule targets and
// provenances, the label alphabet), 4460-4522 (Rule, ParsedEntry), 4680-4720 (_dnsbl_is_ipv4,
// _dnsbl_is_numeric_host), 4725-5100 (the ABP option and regex classifiers, _dnsbl_is_abp_rule_line, parse_abp,
// _dnsbl_strip_hosts_prefix, parse), 5104-5171 (_tally_reject, the wire caps, _normalise_verdict, normalise),
// 5250-5514 (the regex reduction, the band, the Stage-B rule types and reconcile) and 5517-5562
// (_dnsbl_normalise_whitelist).
//
// Python's parse() is parseEntry: pfb_dns_proxy_test.go already holds the name parse. Python's None is nil for a
// pointer, ok == false for a (value, ok) pair, and "" for normaliseVerdict's domain and bucket (an accepted domain is
// never empty, and a reject always has a bucket). Python's keyword defaults (provenance=feed, feed="", group="",
// log="", tally=None) are passed explicitly. _DNSBL_DNS_RELEVANT_OPTS is not translated: nothing reads it.
//
// Python indexes a str by character and Go a string by byte. Every slice below cuts at an ASCII marker or counts with
// utf8.RuneCountInString, so the two agree.
package decider

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/abprule"
)

const (
	DNSBL_KIND_BLOCK = "block"
	DNSBL_KIND_ALLOW = "allow"
	DNSBL_KIND_REGEX = "regex"
)

const (
	DNSBL_CLASS_DATA = "data" // exact match (loaded into dataDB)
	DNSBL_CLASS_ZONE = "zone" // wildcard-incl-self match (loaded into zoneDB)
)

const (
	RULE_TARGET_DOMAIN = "domain"
	RULE_TARGET_REGEX  = "regex"
	RULE_TARGET_MASK   = "mask" // a name with an asterisk, as nameMask writes it
)

const (
	RULE_PROV_USER = "user"
	RULE_PROV_FEED = "feed"
)

// DNSBL_LABEL_CHARS is the lower-cased label alphabet of the domain-shape gate (#723: underscore is deliberate).
const DNSBL_LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-_"

// ruleSignature keeps a rule's anchor and canonical DNS options together for $badfilter matching.
// The option string can contain "important", the canonical "denyallow=" list, and a shape marker.
// Slashes distinguish regex keys from hostnames. Shape markers distinguish subdomain-only and exact anchors.
type ruleSignature struct {
	keyOrPattern string
	dnsOpts      string
}

type rule struct {
	denyAllow    []string
	kind         string
	target       string
	keyOrPattern string
	important    bool
	badfilter    bool
	provenance   string
	feed         string
	group        string
	log          string
	signature    ruleSignature
	wildcard     bool
	exactWWW     bool
	// subdomainsOnly is Python's apex=False: AdGuard's '.domain^' blocks the subdomains, never the domain (issue #4284).
	subdomainsOnly bool
}

type parsedEntry struct {
	kind  string
	value string
}

func dnsblIsIpv4(token string) bool {
	rest := token
	for i := range 4 {
		var p string
		if i < 3 {
			dot := strings.IndexByte(rest, '.')
			if dot < 0 {
				return false
			}
			p, rest = rest[:dot], rest[dot+1:]
		} else {
			if strings.IndexByte(rest, '.') >= 0 {
				return false
			}
			p = rest
		}
		if len(p) == 0 || len(p) > 3 || len(p) > 1 && p[0] == '0' {
			return false
		}
		val := 0
		for j := range len(p) {
			c := p[j]
			if c < '0' || c > '9' {
				return false
			}
			val = val*10 + int(c-'0')
		}
		if val > 255 {
			return false
		}
	}
	return true
}

func dnsblIsNumericHost(token string) bool {
	if strings.IndexByte(token, ':') >= 0 {
		return false
	}
	s := token
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	last := s
	if dot := strings.LastIndexByte(s, '.'); dot >= 0 {
		last = s[dot+1:]
	}
	if pysem.IsASCIIDigits(last) {
		return true
	}
	if len(last) < 2 || last[0] != '0' || (last[1] != 'x' && last[1] != 'X') {
		return false
	}
	for i := 2; i < len(last); i++ {
		c := last[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func dnsblOptName(opt string) string {
	name, _, _ := strings.Cut(opt, "=")
	return strings.TrimFunc(name, pysem.IsSpace)
}

// dnsblClassifyOptions returns ok == false where Python returns None.
func dnsblClassifyOptions(optsStr string) (dnsOpts, denyAllow []string, important, badfilter, ok bool) {
	var kept []string
	conditional := abprule.HasDenyAllow(optsStr)
	for _, raw := range strings.Split(optsStr, ",") {
		opt := strings.TrimFunc(raw, pysem.IsSpace)
		if raw == "" {
			continue
		}
		if conditional && opt != "important" && opt != "badfilter" && !strings.HasPrefix(raw, "denyallow=") {
			return nil, nil, false, false, false
		}
		if opt == "" {
			continue
		}
		if conditional && raw != opt {
			return nil, nil, false, false, false
		}
		name := dnsblOptName(opt)
		if name == "important" {
			important = true
			kept = append(kept, name)
			continue
		}
		if value, found := strings.CutPrefix(raw, "denyallow="); found {
			denyAllow = abprule.ParseDenyAllow(value)
			if denyAllow == nil {
				return nil, nil, false, false, false
			}
			continue
		}
		if name == "badfilter" {
			badfilter = true
			continue // excluded from the signature by design
		}
		return nil, nil, false, false, false
	}
	if denyAllow != nil {
		kept = append(kept, "denyallow="+strings.Join(denyAllow, "|"))
	}
	slices.Sort(kept)
	return kept, denyAllow, important, badfilter, true
}

// AdGuard's extended markers are cosmetic too (issue #4272), in lockstep with feedparse's isABPRuleLine().
var DNSBL_ELEMENT_HIDING_MARKERS = []string{"##", "#@#", "#?#", "#%#", "#$#", "#$?#", "#@$?#", "#@?#", "#@%#", "#@$#"}

func dnsblParseAbpRegex(stripped string) (kind, inner, optsStr string, ok bool) {
	if opts, found := abprule.MatchAllDenyAllow(stripped); found {
		kind := DNSBL_KIND_BLOCK
		if strings.HasPrefix(stripped, "@@") {
			kind = DNSBL_KIND_ALLOW
		}
		return kind, ".*", opts, true
	}
	if abprule.ShortDenyAllow(stripped) {
		short := strings.TrimPrefix(stripped, "@@")
		anchor, opts, _ := strings.Cut(short, "$")
		startOnly := strings.HasPrefix(anchor, "|") && !strings.HasSuffix(anchor, "|") && !strings.HasSuffix(anchor, "^")
		if startOnly || !strings.HasPrefix(anchor, "|") && !strings.HasPrefix(anchor, ".") {
			host := strings.TrimRight(strings.TrimPrefix(anchor, "|"), "^|")
			if strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
				return "", "", "", false
			}

			pattern := strings.ReplaceAll(regexp.QuoteMeta(host), `\*`, ".*")
			if startOnly {
				pattern = "^" + pattern
			} else if host != anchor {
				pattern += "$"
			}
			kind := DNSBL_KIND_BLOCK
			if short != stripped {
				kind = DNSBL_KIND_ALLOW
			}
			return kind, pattern, opts, true
		}
	}
	var body string
	if strings.HasPrefix(stripped, "@@/") {
		kind, body = DNSBL_KIND_ALLOW, stripped[2:]
	} else if strings.HasPrefix(stripped, "/") {
		kind, body = DNSBL_KIND_BLOCK, stripped
	} else {
		return "", "", "", false
	}
	if strings.HasSuffix(body, "/") {
		if len(body) < 2 { // body == "/": Python's body[1:-1] is empty
			return "", "", "", false
		}
		inner, optsStr = body[1:len(body)-1], ""
	} else {
		marker := strings.LastIndex(body, "/$")
		if marker <= 0 {
			return "", "", "", false
		}
		inner, optsStr = body[1:marker], body[marker+2:]
	}
	if inner == "" {
		return "", "", "", false
	}
	return kind, inner, optsStr, true
}

const DNSBL_ABP_COSMETIC_PREFIX_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._,~*-"

// dnsblSubdomainMaskRE is AdGuard's subdomain-only mask '.host^', optionally with '$options' (issue #4284); twin of
// feedparse's isABPRuleLine(), ported from the pattern in the former PHP pfb_dnsbl_is_abp_rule_line().
var dnsblSubdomainMaskRE = regexp.MustCompile(`(?s)^\.[A-Za-z0-9_.-]+\^(?:\$.*)?$`)

// Keep short hostname anchors in step with feedparse's capture guard.

func dnsblIsAbpRuleLine(line string) bool {
	if strings.HasPrefix(line, ",") {
		return false
	}
	_, matchAll := abprule.MatchAllDenyAllow(line)
	if strings.HasPrefix(line, "||") || strings.HasPrefix(line, "@@") ||
		matchAll || abprule.ShortDenyAllow(line) || dnsblSubdomainMaskRE.MatchString(line) {
		return true
	}
	if strings.Contains(line, "#") {
		first, markerLen := -1, 0
		for _, m := range DNSBL_ELEMENT_HIDING_MARKERS {
			if p := strings.Index(line, m); p != -1 && (first == -1 || p < first || p == first && len(m) < markerLen) {
				first, markerLen = p, len(m)
			}
		}
		if first != -1 {
			if first == 0 {
				if markerLen < len(line) {
					if after, _ := utf8.DecodeRuneInString(line[markerLen:]); !pysem.IsSpace(after) {
						return true
					}
				}
			} else if !strings.ContainsFunc(line[:first], func(c rune) bool { return !strings.ContainsRune(DNSBL_ABP_COSMETIC_PREFIX_CHARS, c) }) {
				return true
			}
		}
	}
	if strings.HasPrefix(line, "/") && !strings.HasPrefix(line, "//") {
		if strings.HasSuffix(line, "/") && len(line) > 1 {
			return true
		}
		marker := strings.LastIndex(line, "/$")
		return marker != -1 && marker > 0
	}
	return false
}

func parseAbp(line, provenance, feed, group, log string, tally rejectTally) *rule {
	s := strings.TrimFunc(line, pysem.IsSpace)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "!") || strings.HasPrefix(s, "[") {
		return nil
	}
	if strings.HasPrefix(s, "#") {
		return nil
	}
	if strings.Contains(s, "#") && slices.ContainsFunc(DNSBL_ELEMENT_HIDING_MARKERS, func(marker string) bool { return strings.Contains(s, marker) }) {
		return nil
	}

	if kind, inner, optsStr, ok := dnsblParseAbpRegex(s); ok {
		signature := "/" + inner + "/"
		_, matchAll := abprule.MatchAllDenyAllow(s)
		if matchAll {
			signature = "*"
		} else if abprule.ShortDenyAllow(s) {
			signature, _, _ = strings.Cut(strings.TrimPrefix(s, "@@"), "$")
		}
		var dnsOpts, denyAllow []string
		var important, badfilter bool
		if optsStr != "" {
			dnsOpts, denyAllow, important, badfilter, ok = dnsblClassifyOptions(optsStr)
			if !ok || matchAll && denyAllow == nil {
				return nil
			}
		}
		return &rule{
			denyAllow:    denyAllow,
			kind:         kind,
			target:       RULE_TARGET_REGEX,
			keyOrPattern: inner,
			important:    important,
			badfilter:    badfilter,
			provenance:   provenance,
			feed:         feed,
			group:        group,
			log:          log,
			// issue #4286: the slashes keep a regex apart from a domain rule with the same text.
			signature: ruleSignature{signature, strings.Join(dnsOpts, ",")},
			wildcard:  false,
		}
	}

	shortAnchor := abprule.ShortDenyAllow(s)
	body := strings.TrimPrefix(s, "@@")
	isAllow := strings.HasPrefix(s, "@@|") || shortAnchor && body != s
	exactAllow := isAllow && strings.HasPrefix(body, "|") && !strings.HasPrefix(body, "||")
	isExact := exactAllow || shortAnchor && strings.HasPrefix(body, "|")
	isSubdomains := dnsblSubdomainMaskRE.MatchString(s) || shortAnchor && strings.HasPrefix(body, ".")
	isBlock := !isAllow && (strings.HasPrefix(s, "||") || isSubdomains || shortAnchor)
	if isAllow || isBlock {
		rest, doublePipe := strings.CutPrefix(body, "||")
		if !doublePipe {
			rest = strings.TrimPrefix(rest, "|")
		}
		if isSubdomains {
			rest = body[1:]
		}
		anchor, optsStr, _ := strings.Cut(rest, "$")
		// issue #6586: a '|' at the end stands for the end of the name, where '||domain^' ends anyway.
		anchor, ended := strings.CutSuffix(anchor, "|")
		if exactAllow && !ended && !shortAnchor {
			return nil // the start of a URL ('@@|data:text^'): a skip like the other non-DNS exceptions (issue #4470)
		}
		host, tail, hasSeparator := strings.Cut(anchor, "^")
		if strings.Contains(host, "/") || strings.Contains(tail, "/") || strings.Trim(tail, "^") != "" {
			return nil
		}
		target := RULE_TARGET_DOMAIN
		var dom, bucket string
		if open := strings.TrimRightFunc(anchor, pysem.IsSpace); strings.HasSuffix(open, ".") && !ended {
			host = open + "*" // no '^' ends the name there: more labels follow (issue #6810)
		}
		if strings.Contains(host, "*") {
			target = RULE_TARGET_MASK
			dom, bucket = maskVerdict(host, isExact)
			if dom != "" && shortAnchor && isExact && (!exactAllow || !ended) {
				dom = "|=" + strings.TrimPrefix(dom, "|")
			}
			if below, ok := newNameMask(dom).allBelow(); ok && provenance == RULE_PROV_FEED {
				name, refused := normaliseVerdict(below, false) // '*.tld' is refused as 'tld' is
				if isBlock {
					// These subtree masks follow the same feed policies as .domain^.
					target, isSubdomains, isExact = RULE_TARGET_DOMAIN, true, false
					dom = name
				} else if name == "" {
					dom = ""
				}
				bucket = refused
			}
		} else if dnsblIsNumericHost(host) {
			return nil
		} else {
			dom, bucket = normaliseVerdict(host, false)
		}
		if dom == "" {
			if tally != nil && bucket != "" {
				tallyReject(tally, feed, group, bucket)
			}
			return nil
		}
		var dnsOpts, denyAllow []string
		var important, badfilter bool
		if optsStr != "" {
			var ok bool
			dnsOpts, denyAllow, important, badfilter, ok = dnsblClassifyOptions(optsStr)
			if !ok || shortAnchor && denyAllow == nil {
				return nil
			}
		}
		kind := DNSBL_KIND_BLOCK
		if isAllow {
			kind = DNSBL_KIND_ALLOW
		}
		exactWWW := exactAllow && ended && len(denyAllow) > 0
		if isSubdomains {
			// A marker no option token can spell keeps '.domain^' apart from '||domain^' and from a '/domain/' regex.
			dnsOpts = append([]string{"<subdomains>"}, dnsOpts...)
		} else if exactWWW {
			dnsOpts = append([]string{"<exact-www>"}, dnsOpts...)
		} else if isExact {
			dnsOpts = append([]string{"<exact>"}, dnsOpts...) // apart from '@@||domain^' likewise
		}
		if target == RULE_TARGET_DOMAIN && !isSubdomains && !isExact && (hasSeparator || ended) && disjointDenyAllow(dom, denyAllow) {
			denyAllow = nil // keep the normal indexes when the rule and its exclusions have no name in common
		}
		return &rule{
			denyAllow:      denyAllow,
			kind:           kind,
			target:         target,
			keyOrPattern:   dom,
			important:      important,
			badfilter:      badfilter,
			provenance:     provenance,
			feed:           feed,
			group:          group,
			log:            log,
			signature:      ruleSignature{dom, strings.Join(dnsOpts, ",")},
			exactWWW:       exactWWW,
			wildcard:       !isExact, // ||domain^ / @@||domain^ cover the domain + subdomains
			subdomainsOnly: isSubdomains,
		}
	}

	if strings.HasPrefix(s, "@@") {
		return nil // issue #4470: a non-DNS exception ('@@' not '@@|' or '@@/re/') is a skip, never a reject
	}

	parts := pysem.SplitWhitespace(s, 1)
	if len(parts) == 2 {
		first, target := parts[0], strings.TrimFunc(parts[1], pysem.IsSpace)
		if !dnsblIsIpv4(first) {
			return nil // not a hosts line (a real ABP line never has a bare space)
		}
		if dnsblIsNumericHost(target) {
			return nil // "<ip> <ip>" -> firewall path
		}
		dom, bucket := normaliseVerdict(target, false)
		if dom == "" {
			if tally != nil && bucket != "" {
				tallyReject(tally, feed, group, bucket)
			}
			return nil
		}
		return &rule{
			kind:         DNSBL_KIND_BLOCK,
			target:       RULE_TARGET_DOMAIN,
			keyOrPattern: dom,
			important:    false,
			badfilter:    false,
			provenance:   provenance,
			feed:         feed,
			group:        group,
			log:          log,
			signature:    ruleSignature{dom, ""},
			wildcard:     true, // plain/hosts cover the domain + subdomains (reference oracle)
		}
	}

	if strings.Contains(s, "/") || strings.Contains(s, "*") {
		return nil
	}
	dom, bucket := normaliseVerdict(s, false)
	if dom == "" {
		if tally != nil && bucket != "" {
			tallyReject(tally, feed, group, bucket)
		}
		return nil
	}
	return &rule{
		kind:         DNSBL_KIND_BLOCK,
		target:       RULE_TARGET_DOMAIN,
		keyOrPattern: dom,
		important:    false,
		badfilter:    false,
		provenance:   provenance,
		feed:         feed,
		group:        group,
		log:          log,
		signature:    ruleSignature{dom, ""},
		wildcard:     true,
	}
}

func dnsblStripHostsPrefix(line string) string {
	if first, rest, found := strings.Cut(line, " "); found {
		rest = strings.TrimFunc(rest, pysem.IsSpace)
		if dnsblIsIpv4(first) {
			return rest
		}
		return first
	}
	return line
}

func parseEntry(line string) (parsedEntry, bool) {
	stripped := strings.TrimFunc(line, pysem.IsSpace)
	if stripped == "" {
		return parsedEntry{}, false
	}

	if strings.HasPrefix(stripped, "#") || strings.HasPrefix(stripped, "!") {
		return parsedEntry{}, false
	}
	token := dnsblStripHostsPrefix(stripped)
	token = strings.Trim(strings.TrimFunc(token, pysem.IsSpace), ".")
	if token == "" {
		return parsedEntry{}, false
	}
	// Bare IP -> firewall path (PHP); skipped from the domain build.
	if dnsblIsIpv4(token) {
		return parsedEntry{}, false
	}
	return parsedEntry{kind: DNSBL_KIND_BLOCK, value: token}, true
}

func tallyReject(tally rejectTally, feed, group, bucket string) {
	key := [2]string{feed, group}
	counts, ok := tally[key]
	if !ok {
		counts = map[string]int{"shape": 0, "wire_cap": 0}
		tally[key] = counts
	}
	counts[bucket]++
}

// isDNSBLLabelByte reports whether c is in DNSBL_LABEL_CHARS ("abcdefghijklmnopqrstuvwxyz0123456789-_").
func isDNSBLLabelByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// dnsblWithinWireCaps counts characters as Python's len() does: it runs before the charset check, so a non-ASCII
// label must count the same here for its reject to land in the same bucket.
func dnsblWithinWireCaps(host string) bool {
	const (
		maxHostRunes  = 253
		maxLabelRunes = 63
	)
	total := 0
	labelLen := 0
	for i := 0; i < len(host); {
		b := host[i]
		if b < utf8.RuneSelf {
			if b == '.' {
				labelLen = 0
			} else {
				labelLen++
				if labelLen > maxLabelRunes {
					return false
				}
			}
			i++
		} else {
			_, size := utf8.DecodeRuneInString(host[i:])
			labelLen++
			if labelLen > maxLabelRunes {
				return false
			}
			i += size
		}
		total++
		if total > maxHostRunes {
			return false
		}
	}
	return true
}

func normaliseVerdict(value string, singleLabelOk bool) (domain, bucket string) {
	host := pysem.Lower(strings.Trim(strings.TrimFunc(value, pysem.IsSpace), "."))
	if strings.IndexByte(host, '.') < 0 && !singleLabelOk || dnsblIsNumericHost(host) && !dnsblIsIpv4(host) {
		// A numeric last label makes clients parse the name as an IPv4 literal. Canonical quads
		// stay accepted here: parseEntry owns the bare-IP skip.
		return "", "shape"
	}
	if !dnsblWithinWireCaps(host) {
		return "", "wire_cap"
	}
	for rest := host; ; {
		label, after, hasDot := strings.Cut(rest, ".")
		if strings.Trim(label, "-") == "" { // a hyphen at the edge of a label is refused in host names only: DNS answers such a name (issue #5946)
			return "", "shape"
		}
		for i := range len(label) {
			if !isDNSBLLabelByte(label[i]) {
				return "", "shape"
			}
		}
		if !hasDot {
			break
		}
		rest = after
	}
	return host, ""
}

func normalise(value string) (string, bool) {
	domain, _ := normaliseVerdict(value, false)
	return domain, domain != ""
}

// DNSBL_RX_DOMAIN_LITERAL is Python's re.compile(r"^[A-Za-z0-9_-]+(?:\\\.[A-Za-z0-9_-]+)+$"). Python's "$" also
// matches just before a trailing newline, which RE2's does not: the optional \n and \z spell it out.
var DNSBL_RX_DOMAIN_LITERAL = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\\\.[A-Za-z0-9_-]+)+\n?\z`)

var DNSBL_RX_WILDCARD_PREFIXES = []string{`^(.+\.)?`, `(^|\.)`, `^(?:.+\.)?`}

var DNSBL_RX_EXACT_PREFIXES = []string{`^`}

const DNSBL_RX_WWW_OPT = `(www\.)?`

func dnsblReduceRegex(inner string) (wildcard bool, domain string, ok bool) {
	if !strings.HasSuffix(inner, "$") {
		return false, "", false
	}
	body := inner[:len(inner)-1]
	for _, pre := range DNSBL_RX_WILDCARD_PREFIXES {
		if strings.HasPrefix(body, pre) {
			lit := body[len(pre):]
			if DNSBL_RX_DOMAIN_LITERAL.MatchString(lit) {
				return true, pysem.Lower(strings.ReplaceAll(lit, `\.`, ".")), true
			}
			return false, "", false
		}
	}
	for _, pre := range DNSBL_RX_EXACT_PREFIXES {
		if strings.HasPrefix(body, pre) {
			lit := body[len(pre):]
			if len(lit) >= len(DNSBL_RX_WWW_OPT) && pysem.Lower(lit[:len(DNSBL_RX_WWW_OPT)]) == DNSBL_RX_WWW_OPT {
				lit = lit[len(DNSBL_RX_WWW_OPT):]
			}
			if DNSBL_RX_DOMAIN_LITERAL.MatchString(lit) {
				return false, pysem.Lower(strings.ReplaceAll(lit, `\.`, ".")), true
			}
			return false, "", false
		}
	}
	return false, "", false
}

func dnsblRuleBand(r rule) int {
	user := r.provenance == RULE_PROV_USER
	if r.kind == DNSBL_KIND_ALLOW {
		return allowPriority(r.important, user)
	}
	return blockPriority(r.important, user)
}

type blockDomainRule struct {
	cls        string
	key        string
	band       int
	important  bool
	provenance string
	feed       string
	group      string
	log        string
	// subdomainsOnly (a ZONE from '.host^', issue #4284) leaves the key itself unblocked.
	subdomainsOnly bool
	regex          bool // folded from a regex
}

type allowDomainRule struct {
	domain     string
	wildcard   bool
	band       int
	important  bool
	provenance string
	feed       string
	group      string
}

type regexRule struct {
	denyAllow  []string
	pattern    string
	mask       *nameMask // instead of the pattern, of a rule with an asterisk
	kind       string
	band       int
	important  bool
	provenance string
	feed       string
	group      string
	log        string
}

type reconcileResult struct {
	blockDomains          []blockDomainRule
	allowDomains          []allowDomainRule
	blockRegexIrreducible []regexRule
	allowRegexIrreducible []regexRule
	importantRules        bool
	pruned                int
	reduced               int
	skippedBadfilter      int
}

// kindSignature is what a $badfilter rule takes out. Issue #4286: keyed by kind too, so an allow's $badfilter never prunes a block, nor
// the reverse.
type kindSignature struct {
	kind      string
	signature ruleSignature
}

// pruneBadfilter is reconcile's first step, which the RAM gate shares: rules without the $badfilter rules (skipped) and
// without the feed rules a feed $badfilter of their kind and signature names (pruned). A USER rule is never pruned, and a
// USER $badfilter prunes nothing.
func pruneBadfilter(rules []rule) (survivors []rule, skipped, pruned int) {
	badSigs := map[kindSignature]struct{}{}
	for _, r := range rules {
		if r.badfilter && r.provenance == RULE_PROV_FEED {
			badSigs[kindSignature{r.kind, r.signature}] = struct{}{}
		}
	}
	for _, r := range rules {
		if r.badfilter {
			skipped++
			continue // the $badfilter rule itself never emits a decision
		}
		if _, bad := badSigs[kindSignature{r.kind, r.signature}]; r.provenance == RULE_PROV_FEED && bad {
			pruned++
			continue // pruned by a feed $badfilter (USER rules are never here)
		}
		survivors = append(survivors, r)
	}
	return survivors, skipped, pruned
}

// reconcile never reads tlds (Python keeps it for signature stability) and mutates no argument.
func reconcile(rules []rule, tlds map[string]map[string]string, exclusion map[string]struct{}, tally rejectTally) reconcileResult {
	// --- Step 1: feed-only $badfilter prune
	var result reconcileResult
	survivors, skipped, pruned := pruneBadfilter(rules)
	result.skippedBadfilter, result.pruned = skipped, pruned

	// --- Steps 2-4: reduce, classify, band
	for _, r := range survivors {
		// A surviving rule engages the numeric branch (vs today's fast path)
		// whenever it is $important, or a feed ALLOW (@@), or a feed regex.
		if r.important || r.provenance == RULE_PROV_FEED && r.kind == DNSBL_KIND_ALLOW {
			result.importantRules = true
		}

		var wildcard bool
		var domain string
		switch r.target {
		case RULE_TARGET_REGEX, RULE_TARGET_MASK:
			var mask *nameMask
			var reduced bool
			if r.target == RULE_TARGET_MASK {
				mask = newNameMask(r.keyOrPattern)
			} else {
				wildcard, domain, reduced = dnsblReduceRegex(r.keyOrPattern)
			}
			if !reduced {
				// Irreducible -> hand the RAW pattern through as a compile candidate.
				if r.provenance == RULE_PROV_FEED {
					result.importantRules = true // any feed regex engages numeric path
				}
				rr := regexRule{
					denyAllow:  r.denyAllow,
					pattern:    r.keyOrPattern,
					mask:       mask,
					kind:       r.kind,
					band:       dnsblRuleBand(r),
					important:  r.important,
					provenance: r.provenance,
					feed:       r.feed,
					group:      r.group,
					log:        r.log,
				}
				if r.kind == DNSBL_KIND_ALLOW {
					result.allowRegexIrreducible = append(result.allowRegexIrreducible, rr)
				} else {
					result.blockRegexIrreducible = append(result.blockRegexIrreducible, rr)
				}
				continue
			}
			// #753: the folded literal is an exact/wildcard match KEY -- an over-cap key can never match a
			// queryable qname, so drop the rule outright.
			if !dnsblWithinWireCaps(domain) {
				if tally != nil {
					tallyReject(tally, r.feed, r.group, "wire_cap")
				}
				continue
			}
			result.reduced++
		case RULE_TARGET_DOMAIN:
			wildcard, domain = r.wildcard, r.keyOrPattern
		default: // defensive; parseAbp only emits domain/regex
			continue
		}

		band := dnsblRuleBand(r)
		if r.kind == DNSBL_KIND_ALLOW {
			result.allowDomains = append(result.allowDomains, allowDomainRule{
				domain:     domain,
				wildcard:   wildcard,
				band:       band,
				important:  r.important,
				provenance: r.provenance,
				feed:       r.feed,
				group:      r.group,
			})
		} else {
			// ||host^ (and a wildcard-shaped regex fold) emits a ZONE keyed at the anchor at any depth (#718); a TLD
			// exclusion still opts a domain out of wildcarding, and a wildcard=False fold stays DATA.
			cls := DNSBL_CLASS_DATA
			if _, excluded := exclusion[domain]; wildcard && !excluded {
				cls = DNSBL_CLASS_ZONE
			} else if r.subdomainsOnly {
				continue // issue #4284: exact DATA would block only the excluded apex
			}
			block := blockDomainRule{
				cls:            cls,
				key:            domain,
				band:           band,
				important:      r.important,
				provenance:     r.provenance,
				feed:           r.feed,
				group:          r.group,
				log:            r.log,
				subdomainsOnly: r.subdomainsOnly,
				regex:          r.target == RULE_TARGET_REGEX,
			}
			result.blockDomains = append(result.blockDomains, block)
			// ^(www\.)?name$ names www.name too (issue #5947); an allow of name covers that already.
			if block.regex && strings.HasPrefix(pysem.Lower(r.keyOrPattern), "^"+DNSBL_RX_WWW_OPT) && dnsblWithinWireCaps("www."+domain) {
				block.key = "www." + domain
				result.blockDomains = append(result.blockDomains, block)
			}
		}
	}

	return result
}

// whitelistLine is the name of a line of a Custom Source on Permit, and whether it allows all the names below too, which
// a leading dot says. The domain is "" for a line refused, for the reason bucket.
func whitelistLine(line string) (domain string, wildcard bool, bucket string) {
	body, www := line, len(line) >= 4 && pysem.Lower(line[:4]) == "www."
	if www {
		body = line[4:]
	}
	wildcard = strings.HasPrefix(body, ".")
	domain, bucket = normaliseVerdict(body, wildcard)
	if domain == "" && www {
		// `www.com`: the remainder is one label but the whole name is valid; the query-time lookup matches it exactly.
		wildcard = false
		domain, bucket = normaliseVerdict(line, false)
	}
	return domain, wildcard, bucket
}

// dnsblNormaliseWhitelist returns an unordered map where Python returns an insertion-ordered dict.
func dnsblNormaliseWhitelist(userWhitelist []string, tally rejectTally, source string) map[string]whiteEntry {
	whiteDB := map[string]whiteEntry{}
	for _, raw := range userWhitelist {
		line := strings.TrimFunc(raw, pysem.IsSpace)
		if line == "" {
			continue
		}
		domain, wildcard, bucket := whitelistLine(line)
		if domain == "" {
			if tally != nil && bucket != "" {
				tallyReject(tally, source, "DNSBL", bucket)
			}
			continue
		}
		newEntry := whiteEntry{wildcard: wildcard, important: true, band: PRIO_USER_ALLOW, hasBand: true}
		// issue #3191: colliding `.apex` / `www.apex` / bare apex widen, never last-wins demote.
		whiteAdd(whiteDB, domain, newEntry)
	}
	return whiteDB
}
