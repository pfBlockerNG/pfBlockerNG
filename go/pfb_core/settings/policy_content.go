package settings

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

const (
	lowerToken  = `^[^\p{C}\p{Z}A-Z#]+$` // the Outpost's text area cuts a line at #
	listToken   = `^[^\p{C}\p{Z},]+$`
	domainToken = `^[a-z0-9_.-]{1,254}$`
	regexLine   = `^[^\p{C}\p{Z}#](?:[^\p{C}]*[^\p{C}\p{Z}])?$`
)

// policyContentFields is what one Group Policy decides (issue #1621), named as Baseline's own settings in dns and policy/dnsbl where
// they say the same. A list that is empty is off. A permitted or denied domain is itself alone, or with a leading dot itself and all
// its subdomains.
func policyContentFields() []Field {
	domains := func(name string) Field {
		f := stringList(name, "domain", domainToken)
		f.Check = checkWhitelistDomain
		return f
	}
	permit, deny := domains("permit"), domains("deny")
	permit.Admit, deny.Admit = admitDomain("permit", decider.Permits), admitDomain("block", decider.Denies)
	patterns := func(name string) Field {
		f := stringList(name, "pattern", regexLine)
		f.Admit = admitRegex
		return f
	}
	return []Field{
		stringList("dnsblGroups", "group", clientName), // of feeds/dnsbl, or the title of a Blacklist category provider
		permit, deny, patterns("permitRegex"), patterns("denyRegex"),
		{Name: "tldWildcard", Type: TypeBool, Default: false},
		stringList("tldExclusions", "domain", lowerToken),
		stringList("tldAllow", "tld", listToken),
		{Name: "top1m", Type: TypeBool, Default: false},
		top1mCount(),
		stringList("top1mInclusions", "tld", `^[A-Za-z0-9_-]+$`),
		{Name: "idnMode", Type: TypeEnum, Default: "off", Enum: idnModes},
		{Name: "idnBlockMalicious", Type: TypeBool, Default: true},
		{Name: "idnEscalateSuspicious", Type: TypeBool, Default: false},
		{Name: "cnameValidation", Type: TypeBool, Default: false},
		noAaaaList(),
		{Name: "safeSearch", Type: TypeBool, Default: false},
		safeSearchYoutube(),
		{Name: "safeSearchDoh", Type: TypeBool, Default: false},
		stringList("safeSearchDohList", "host", listToken),
		{Name: "logging", Type: TypeEnum, Default: "disabled_log", Enum: dnsblMechanisms},
	}
}

// checkPolicyContent refuses a policy that decides nothing, or that bypasses all and decides something too, and rules that permit and
// deny the same.
func checkPolicyContent(p map[string]any) []FieldError {
	filled := func(list string) bool { return len(p[list].([]any)) > 0 }
	decides := filled("dnsblGroups") || filled("permit") || filled("deny") || filled("permitRegex") || filled("denyRegex") || filled("tldAllow") ||
		p["top1m"] == true || p["idnMode"] != "off" || filled("noAaaaList") || p["safeSearch"] == true || p["safeSearchYoutube"] != "Disable" ||
		p["safeSearchDoh"] == true && filled("safeSearchDohList")
	switch {
	case p["bypassAll"] == true && decides:
		return []FieldError{{"bypassAll", "Bypass all permits every domain: the policy can hold nothing else that decides"}}
	case p["bypassAll"] == true:
		return nil
	case !decides:
		return []FieldError{{"dnsblGroups", "the policy decides nothing: it needs a DNSBL group, a rule, another feature that decides, or Bypass all"}}
	case p["top1m"] == true && !filled("top1mInclusions"):
		return []FieldError{{"top1mInclusions", "TOP1M needs at least one TLD"}}
	}
	var errs []FieldError
	for _, pair := range []struct {
		permit, deny, key string
		meaning           func(string) string
	}{{"permit", "deny", "domain", func(rule string) string { return strings.TrimRight(rule, ".") }}, {"permitRegex", "denyRegex", "pattern", regexPattern}} {
		permitted := map[string]bool{}
		for _, rule := range texts(p, pair.permit, pair.key) {
			permitted[pair.meaning(rule)] = true
		}
		for i, rule := range texts(p, pair.deny, pair.key) {
			if permitted[pair.meaning(rule)] {
				errs = append(errs, FieldError{fmt.Sprintf("%s[%d].%s", pair.deny, i, pair.key), "the policy permits it too"})
			}
		}
	}
	return errs
}

// admitDomain holds a domain a write adds to what the decider serves.
func admitDomain(verb string, serves func(string) bool) func(map[string]any) []FieldError {
	return func(item map[string]any) []FieldError {
		if !serves(item["domain"].(string)) {
			return []FieldError{{"domain", "is not a domain that DNSBL can " + verb}}
		}
		return nil
	}
}

// regexPattern is a regular expression without its description, which follows a #.
func regexPattern(line string) string {
	pattern, _ := regexrules.SplitRegexLine(line)
	return strings.TrimSpace(pattern)
}

// admitRegex holds a pattern a write adds to what the decider serves.
func admitRegex(item map[string]any) []FieldError {
	if _, err := regexrules.Compile(regexPattern(item["pattern"].(string)), false); err != nil {
		return []FieldError{{"pattern", "is refused: " + err.Error()}}
	}
	return nil
}

// DNSBLGroups are the DNSBL groups that are on, as a Group Policy names them: those of feeds/dnsbl and the selected Blacklist category
// providers of schedule.
func DNSBLGroups(feeds, schedule map[string]any) map[string]bool {
	on := map[string]bool{}
	for _, g := range items(feeds, "groups") {
		if g["action"] == "unbound" {
			on[g["name"].(string)] = true
		}
	}
	if schedule["categoryUpdates"] == true {
		for _, p := range items(schedule, "categoryProviders") {
			if p["selected"] == true {
				on[p["title"].(string)] = true
			}
		}
	}
	return on
}

// checkPolicies is the schema's check of the Group Policies against the other projections.
func checkPolicies(before, after map[string]map[string]any) []FieldError {
	return append(checkGroupReferences(before, after), checkRegexCap(before, after)...)
}

// checkRegexCap refuses a pattern that a policy gains and that the 200-character limit of `dns` leaves out of the build.
func checkRegexCap(before, after map[string]map[string]any) []FieldError {
	if after["dns"]["regexCap"] != true {
		return nil
	}
	lists := []string{"permitRegex", "denyRegex"}
	type pattern struct{ policy, list, line string }
	held := map[pattern]bool{}
	for _, p := range items(before["policy/clients"], "policies") {
		for _, list := range lists {
			for _, line := range texts(p, list, "pattern") {
				held[pattern{p["id"].(string), list, line}] = true
			}
		}
	}
	var errs []FieldError
	for i, p := range items(after["policy/clients"], "policies") {
		for _, list := range lists {
			for j, line := range texts(p, list, "pattern") {
				if held[pattern{p["id"].(string), list, line}] {
					continue
				}
				if _, err := regexrules.Compile(regexPattern(line), true); err != nil {
					errs = append(errs, FieldError{fmt.Sprintf("policy/clients.policies[%d].%s[%d].pattern", i, list, j), "is refused: " + err.Error()})
				}
			}
		}
	}
	return errs
}

// checkGroupReferences refuses a change after which a Group Policy names a DNSBL group that is not on. A reference the configuration held
// broken before is no reason to refuse: that policy does not apply, and the administrator has been told. Nor can a change leave a group that
// is not there, on or off, among those for policies only: it would keep a group made later by that name out of Baseline.
func checkGroupReferences(before, after map[string]map[string]any) []FieldError {
	type reference struct{ policy, group string }
	broken := map[reference]bool{}
	on := DNSBLGroups(before["feeds/dnsbl"], before["schedule"])
	for _, p := range items(before["policy/clients"], "policies") {
		for _, g := range texts(p, "dnsblGroups", "group") {
			broken[reference{p["id"].(string), g}] = !on[g]
		}
	}
	on = DNSBLGroups(after["feeds/dnsbl"], after["schedule"])
	var errs []FieldError
	for i, p := range items(after["policy/clients"], "policies") {
		for j, g := range texts(p, "dnsblGroups", "group") {
			if !on[g] && !broken[reference{p["id"].(string), g}] {
				errs = append(errs, FieldError{fmt.Sprintf("policy/clients.policies[%d].dnsblGroups[%d].group", i, j),
					fmt.Sprintf("the Group Policy %q uses the DNSBL group %q, which would not exist or be disabled", p["name"], g)})
			}
		}
	}
	there := func(values map[string]map[string]any) []string {
		return slices.Concat(texts(values["feeds/dnsbl"], "groups", "name"), texts(values["schedule"], "categoryProviders", "title"))
	}
	was, now, held := there(before), there(after), texts(before["policy/clients"], "policyOnlyGroups", "group")
	for i, g := range texts(after["policy/clients"], "policyOnlyGroups", "group") {
		if gone := slices.Contains(held, g) && !slices.Contains(was, g); !gone && !slices.Contains(now, g) {
			errs = append(errs, FieldError{fmt.Sprintf("policy/clients.policyOnlyGroups[%d].group", i), fmt.Sprintf("there is no DNSBL group %q", g)})
		}
	}
	return errs
}
