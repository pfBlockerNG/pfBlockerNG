package decider

import (
	"fmt"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Layer is what one Group Policy decides (issue #1621), as WriteSnapshot builds it: like Baseline, from a DNSBL set and the dns and
// policy/dnsbl settings, here with the policy's own values in them, and from the rules only a policy has.
type Layer struct {
	ID          string
	Bypass      bool // it permits everything: nothing below is read
	Set         dnsbl.Set
	DNS, Policy map[string]any
	Deny        []string // domains: itself alone, or with a leading dot itself and all its subdomains
	Off         Features // what it switches off in every layer after it
	PermitRegex []string // a pattern to a line, with its description
}

// Features are the switches that a Group Policy can leave alone, turn on, or turn off for every layer after it (issue #1617). The
// snapshot file holds them: a bit keeps its meaning.
type Features uint16

const (
	FeatureNoAAAA Features = 1 << iota
	FeatureSafeSearch
	FeatureYouTube
	FeatureDoH
	FeatureTLDAllow
	FeatureIDN
	FeatureCNAME
	FeatureTop1m
	FeatureRegex
)

// Policies are the Group Policies of one Update: what each that is on decides, and who all of them apply to and when, in their order
// (clientpolicy.Config as JSON), which the decider holds for Core as it is (DNSBLStatus.Clients). One file has both, so both change
// together.
type Policies struct {
	Clients []byte
	Layers  []Layer
}

// fileLayer is a layer in the file, in the order their tables follow; one that bypasses all has none.
type fileLayer struct {
	ID     string
	Bypass bool
	Off    Features
}

func (l Layer) fault(err error) error {
	if l.ID == "" {
		return err
	}
	return fmt.Errorf("the Group Policy %s: %w", l.ID, err)
}

// PolicyDeny is the feed and the group of what a policy's own Deny blocks.
const PolicyDeny = "DNSBL_Policy"

// denied is the domain of a Deny rule, "" when it is none that a query can have.
func denied(rule string) string {
	domain, _ := normaliseVerdict(rule, strings.HasPrefix(rule, "."))
	if dnsblIsIpv4(domain) {
		return ""
	}
	return domain
}

// Denies is whether a Layer can block by rule, one of its Deny.
func Denies(rule string) bool { return denied(rule) != "" }

// Permits is whether a Layer can permit by rule, one of its Set's Whitelist.
func Permits(rule string) bool {
	domain, _ := normaliseVerdict(rule, strings.HasPrefix(rule, "."))
	return domain != ""
}

// addRules puts the rules only a policy has in its built tables, at a user's bands. A Permit of a subtree is in the build's whitelist. A denied domain goes in as it is written, where a
// feed's row would grow to a whole zone with TLD Wildcard on.
func (l Layer) addRules(s *snapshot, regexCap bool) {
	for _, rule := range l.Set.Whitelist {
		if domain, _ := normaliseVerdict(rule, false); domain != "" && !strings.HasPrefix(rule, ".") {
			s.permitExact[domain] = true
		}
	}
	index := len(s.feedGroupIndexDB)
	for _, rule := range l.Deny {
		subtree := strings.HasPrefix(rule, ".")
		domain := denied(rule)
		if domain == "" {
			continue
		}
		s.feedGroupIndexDB[index] = feedGroup{PolicyDeny, PolicyDeny}
		db := s.dataDB
		if subtree {
			db = s.zoneDB
		}
		db[domain] = &blockEntry{log: s.builtinLogFlag, index: index, band: PRIO_USER_BLOCK, groupOwner: PolicyDeny, groupOrigin: "builtin",
			hasGroupOwner: true, hasGroupOrigin: true}
		s.importantRules = true // else a feed's narrower entry would answer, and be named, first
	}
	for name, entry := range dnsblCompileUserRegex(loadUserRegexEntries(strings.Join(l.PermitRegex, "\n")), regexCap).items() {
		entry.band = PRIO_USER_ALLOW
		s.userAllowRegexDB.set("permit_"+name, entry)
		s.importantRules = true // the plain path reads no permit regex
	}
}
