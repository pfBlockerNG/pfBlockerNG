package decider

import (
	"regexp/syntax"
	"slices"
	"strings"
)

// regexSuffixAnchor returns a lowercase multi-label domain suffix (e.g. "example.com") that every string matching
// pattern must end with at a DNS label boundary (exact match or ".<anchor>"), or "" when no safe anchor can be proved.
func regexSuffixAnchor(pattern string) string {
	if !strings.Contains(pattern, "$") && !strings.Contains(pattern, `\z`) {
		return ""
	}
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return ""
	}
	var items []*syntax.Regexp
	var flatten func(re *syntax.Regexp)
	flatten = func(re *syntax.Regexp) {
		switch re.Op {
		case syntax.OpCapture:
			flatten(re.Sub[0])
		case syntax.OpConcat:
			for _, sub := range re.Sub {
				flatten(sub)
			}
		case syntax.OpEmptyMatch:
		default:
			items = append(items, re)
		}
	}
	flatten(parsed)
	if len(items) == 0 || items[len(items)-1].Op != syntax.OpEndText {
		return ""
	}
	for len(items) > 0 && items[len(items)-1].Op == syntax.OpEndText {
		items = items[:len(items)-1]
	}

	// Collect trailing literal domain runes from right to left.
	var rev []byte
	consumedAll := true
	firstLit := len(items)
	for i := len(items) - 1; i >= 0 && items[i].Op == syntax.OpLiteral; i-- {
		firstLit = i
		fold := items[i].Flags&syntax.FoldCase != 0
		for j := len(items[i].Rune) - 1; j >= 0; j-- {
			b, ok := domainAnchorByte(items[i].Rune[j], fold)
			if !ok {
				consumedAll = false
				break
			}
			rev = append(rev, b)
		}
		if !consumedAll {
			break
		}
	}
	if len(rev) == 0 {
		return ""
	}
	slices.Reverse(rev)
	suffix := string(rev)
	if strings.HasSuffix(suffix, ".") {
		return ""
	}

	hasBoundary := strings.HasPrefix(suffix, ".") || (consumedAll && firstLit > 0 && endsWithDomainBoundary(items[firstLit-1]))
	anchor := suffix
	if hasBoundary {
		anchor = strings.TrimLeft(suffix, ".")
	} else {
		var ok bool
		if _, anchor, ok = strings.Cut(suffix, "."); !ok {
			return ""
		}
	}
	if !strings.Contains(anchor, ".") || strings.HasPrefix(anchor, ".") || strings.Contains(anchor, "..") {
		return ""
	}
	return anchor
}

func domainAnchorByte(r rune, fold bool) (byte, bool) {
	switch {
	case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		return byte(r), true
	case fold && r >= 'A' && r <= 'Z':
		return byte(r + ('a' - 'A')), true
	default:
		return 0, false
	}
}

func endsWithDomainBoundary(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText:
		return true
	case syntax.OpLiteral:
		return len(re.Rune) > 0 && re.Rune[len(re.Rune)-1] == '.'
	case syntax.OpCapture:
		return endsWithDomainBoundary(re.Sub[0])
	case syntax.OpConcat:
		for i := len(re.Sub) - 1; i >= 0; i-- {
			if re.Sub[i].Op == syntax.OpEmptyMatch {
				continue
			}
			return endsWithDomainBoundary(re.Sub[i])
		}
		return false
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return false
		}
		for _, branch := range re.Sub {
			if !endsWithDomainBoundary(branch) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
