package abprule

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxDomainBytes = 253
	maxLabelBytes  = 63
)

var shortAnchor = regexp.MustCompile(`^(?:@@)?(?:\|[\pL\pM\pN_.。．｡*-]+(?:\^\|?|\|)?|\.[\pL\pM\pN_.-]+(?:\^\|?|\|)|[\pL\pN_*\-][\pL\pM\pN_.*。．｡-]*(?:\^\|?|\|)?)\$`)
var exclusionDomain = regexp.MustCompile(`\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)*[A-Za-z][A-Za-z0-9-]*[A-Za-z]\z`)

func Options(line string) string {
	line = strings.TrimPrefix(line, "@@")
	if strings.HasPrefix(line, "/") {
		if strings.HasSuffix(line, "/") {
			return ""
		}
		if at := strings.LastIndex(line, "/$"); at > 0 {
			return line[at+2:]
		}
		return ""
	}
	anchor, options, _ := strings.Cut(line, "$")
	if strings.Contains(anchor, "#") {
		return ""
	}
	return options
}

func HasDenyAllow(options string) bool {
	if !strings.Contains(options, "denyallow") {
		return false
	}
	for opt := range strings.SplitSeq(options, ",") {
		name, _, _ := strings.Cut(opt, "=")
		if strings.TrimSpace(name) == "denyallow" {
			return true
		}
	}
	return false
}

func ShortDenyAllow(line string) bool {
	if !HasDenyAllow(Options(line)) || !shortAnchor.MatchString(line) {
		return false
	}
	anchor, _, _ := strings.Cut(strings.TrimPrefix(line, "@@"), "$")
	host := strings.Trim(strings.TrimRight(anchor, "^|"), "|.")
	if strings.Contains(anchor, "..") || len(host) > maxDomainBytes && len(host) == utf8.RuneCountInString(host) {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) > maxLabelBytes && len(label) == utf8.RuneCountInString(label) {
			return false
		}
	}
	return true
}

func MatchAllDenyAllow(line string) (string, bool) {
	rule := strings.TrimPrefix(line, "@@")
	anchor, options, found := strings.Cut(rule, "$")
	return options, found && (anchor == "" || anchor == "*" || anchor == "|" || anchor == "||*^") && HasDenyAllow(options)
}

func ParseDenyAllow(value string) []string {
	domains := strings.Split(value, "|")
	for i, domain := range domains {
		name, wildcard := strings.CutSuffix(domain, ".*")
		check := name
		if wildcard {
			check += ".com"
		}
		if len(domain) > maxDomainBytes || !exclusionDomain.MatchString(check) {
			return nil
		}
		normalised := strings.ToLower(domain)
		for label := range strings.SplitSeq(normalised, ".") {
			const minALabelLength = 8 // minimum supported by the reference matcher
			if len(label) > maxLabelBytes || strings.HasPrefix(label, "xn--") && len(label) < minALabelLength {
				return nil
			}
		}
		domains[i] = normalised
	}
	slices.Sort(domains)
	compact := slices.Compact(domains)
	if len(compact) < len(domains) {
		return slices.Clone(compact)
	}
	return compact
}

// ValidDenyAllowOptions checks the option syntax shared by feed staging and DNS compilation.
// A repeated valid exclusion replaces the earlier value.
func ValidDenyAllowOptions(options string) bool {
	for raw := range strings.SplitSeq(options, ",") {
		switch raw {
		case "", "important", "badfilter":
		default:
			value, ok := strings.CutPrefix(raw, "denyallow=")
			if !ok || ParseDenyAllow(value) == nil {
				return false
			}
		}
	}
	return true
}
