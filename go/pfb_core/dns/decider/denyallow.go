package decider

import (
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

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
	if len(exclusions) == 0 {
		return false
	}
	var suffix string
	var lookedUp, icann bool
	for _, domain := range exclusions {
		if stem, wildcard := strings.CutSuffix(domain, ".*"); wildcard {
			if !lookedUp {
				suffix, icann = publicsuffix.PublicSuffix(name)
				lookedUp = true
			}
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
