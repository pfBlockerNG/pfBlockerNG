package decider

import (
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

type conditionalDomainMode uint8

const (
	conditionalExact conditionalDomainMode = iota + 1
	conditionalExactWWW
	conditionalSubtree
	conditionalChildren
)

func (mode conditionalDomainMode) matches(anchor, name string) bool {
	switch mode {
	case conditionalExact:
		return name == anchor
	case conditionalExactWWW:
		return name == anchor || name == "www."+anchor
	case conditionalSubtree:
		return withinDomain(name, anchor)
	case conditionalChildren:
		return strings.HasSuffix(name, "."+anchor)
	default:
		return false
	}
}

func withinDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

func disjointDenyAllow(anchor string, exclusions []string) bool {
	for _, domain := range exclusions {
		if strings.HasSuffix(domain, ".*") || withinDomain(anchor, domain) || withinDomain(domain, anchor) {
			return false
		}
	}
	return true
}

// A terminal .* stands for an ICANN public suffix, including multi-label ones.
func denyAllowExcludes(name string, exclusions []string) bool {
	for _, domain := range exclusions {
		if stem, wildcard := strings.CutSuffix(domain, ".*"); wildcard {
			suffix, icann := publicsuffix.PublicSuffix(name)
			if icann && withinDomain(name, stem+"."+suffix) {
				return true
			}
		} else if withinDomain(name, domain) {
			return true
		}
	}
	// The reference DNS matcher skips IP literals even when a regex matches them.
	_, err := netip.ParseAddr(name)
	return err == nil
}
