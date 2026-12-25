package settings

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

const (
	lowerToken  = `^[^\p{C}\p{Z}A-Z#]+$` // the Outpost's text area cuts a line at #
	listToken   = `^[^\p{C}\p{Z},]+$`
	domainToken = `^[a-z0-9_.-]{1,254}$`
	// FallThrough is a policy that says nothing of a feature.
	FallThrough = "fallthrough"
	regexLine   = `^[^\p{C}\p{Z}#](?:[^\p{C}]*[^\p{C}\p{Z}])?$`
)

// policyContentFields is what one Group Policy decides (issue #1621), named as Baseline's own settings in dns and policy/dnsbl where
// they say the same. A feature that a policy can switch falls through to the next one, or is on for what the policy decides, or is off there
// and in every policy after it, Baseline included; its list says something only while it is on. A permitted or denied domain is itself alone, or with a leading dot itself and all
// its subdomains.
func policyContentFields() []Field {
	domains := func(name string) Field {
		f := stringList(name, "domain", domainToken)
		f.Check = checkWhitelistDomain
		return f
	}
	permit, deny := domains("permit"), domains("deny")
	permit.Admit, deny.Admit = admitDomain(domainNotPermittable, decider.Permits), admitDomain(domainNotBlockable, decider.Denies)
	patterns := func(name string) Field {
		f := stringList(name, "pattern", regexLine)
		f.Added = addedRegex
		return f
	}
	return []Field{
		stringList("dnsblGroups", "group", clientName), // of feeds/dnsbl, or the title of a Blacklist category provider
		permit, deny, patterns("permitRegex"), patterns("denyRegex"),
		feature("regex"),       // denyRegex
		feature("tldWildcard"), // falling through, the policy's groups are as Baseline's: no later layer builds them
		stringList("tldExclusions", "domain", lowerToken),
		feature("tldAllow"),
		stringList("tldAllowList", "tld", listToken),
		feature("top1m"),
		top1mCount(),
		stringList("top1mInclusions", "tld", `^[A-Za-z0-9_-]+$`),
		{Name: "idnMode", Type: TypeEnum, Default: FallThrough, Enum: append([]string{FallThrough}, idnModes...)},
		{Name: "idnBlockMalicious", Type: TypeBool, Default: true},
		{Name: "idnEscalateSuspicious", Type: TypeBool, Default: false},
		feature("cnameValidation"),
		feature("noAaaa"),
		noAaaaList(),
		feature("safeSearch"),
		{Name: "safeSearchYoutube", Type: TypeEnum, Default: FallThrough, Enum: append([]string{FallThrough}, safeSearchYoutube().Enum...)},
		feature("safeSearchDoh"),
		stringList("safeSearchDohList", "host", listToken),
		{Name: "logging", Type: TypeEnum, Default: "disabled_log", Enum: dnsblMechanisms},
		{Name: "ztaMode", Type: TypeEnum, Default: FallThrough, Enum: append([]string{FallThrough}, ztaModes...)},
		{Name: "ztaExempt", Type: TypeString, Default: "", Pattern: clientNameOrNone}, // the platform's alias, by name
		{Name: "ztaShared", Type: TypeBool, Default: false},
	}
}

// feature is a feature that a policy can switch.
func feature(name string) Field {
	return Field{Name: name, Type: TypeEnum, Default: FallThrough, Enum: []string{FallThrough, "on", "off"}}
}

// checkPolicyContent refuses a policy that decides nothing, or that bypasses all and decides something too, a feature that is on
// with nothing in its list, and rules that permit and deny the same.
func checkPolicyContent(p map[string]any) []FieldError {
	filled := func(list string) bool { return len(p[list].([]any)) > 0 }
	// On for CNAME Validation and either setting of Wildcard Blocking only say how a rule counts
	decides := slices.ContainsFunc([]string{"dnsblGroups", "permit", "deny", "permitRegex"}, filled) || p["cnameValidation"] == "off" || p["ztaExempt"] != "" || p["ztaShared"] == true ||
		slices.ContainsFunc([]string{"ztaMode", "regex", "tldAllow", "top1m", "idnMode", "noAaaa", "safeSearch", "safeSearchYoutube", "safeSearchDoh"},
			func(feature string) bool { return p[feature] != FallThrough })
	switch {
	case p["bypassAll"] == true && decides:
		return []FieldError{at("bypassAll", bypassAllAlone.With())}
	case p["bypassAll"] == true:
		return nil
	case !decides:
		return []FieldError{at("dnsblGroups", policyDecidesNothing.With())}
	}
	var errs []FieldError
	for _, f := range []struct {
		feature, list string
		required      reason.Kind
	}{{"regex", "denyRegex", regexRequired}, {"tldAllow", "tldAllowList", tldAllowTLDRequired}, {"top1m", "top1mInclusions", topListTLDRequired},
		{"noAaaa", "noAaaaList", noAaaaDomainRequired}, {"safeSearchDoh", "safeSearchDohList", dohServerRequired}} {
		if p[f.feature] == "on" && !filled(f.list) {
			errs = append(errs, at(f.list, f.required.With()))
		}
	}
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
				errs = append(errs, at(fmt.Sprintf("%s[%d].%s", pair.deny, i, pair.key), permittedToo.With()))
			}
		}
	}
	return errs
}

// admitDomain holds a domain a write adds to what the decider serves.
func admitDomain(refusal reason.Kind, serves func(string) bool) func(map[string]any) []FieldError {
	return func(item map[string]any) []FieldError {
		if !serves(item["domain"].(string)) {
			return []FieldError{at("domain", refusal.With())}
		}
		return nil
	}
}

// regexPattern is a regular expression without its description, which follows a #.
func regexPattern(line string) string {
	pattern, _ := regexrules.SplitRegexLine(line)
	return strings.TrimSpace(pattern)
}

// addedRegex holds a pattern a change adds to what the decider serves. A line is its pattern: one whose description alone changed adds
// none, and one without a pattern is the list's key rule's to refuse.
func addedRegex(item map[string]any, current []any) []FieldError {
	pattern := regexPattern(item["pattern"].(string))
	if pattern == "" || slices.ContainsFunc(current, func(c any) bool { return regexPattern(c.(map[string]any)["pattern"].(string)) == pattern }) {
		return nil
	}
	if why := regexRefusal(item["pattern"].(string), false); why != nil {
		return []FieldError{at("pattern", why)}
	}
	return nil
}

// regexRefusal is why the decider does not serve a pattern, with or without the 200-character limit, or nil.
func regexRefusal(line string, capped bool) *reason.Reason {
	pattern := regexPattern(line)
	_, err := regexrules.Compile(pattern, capped)
	switch {
	case err == nil:
		return nil
	case capped && utf8.RuneCountInString(pattern) > regexrules.REGEX_STATIC_LEN_CAP:
		return regexTooLong.With(regexrules.REGEX_STATIC_LEN_CAP)
	}
	return invalidRegex.With(err.Error())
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

// checkRegexes refuses a pattern that a policy, or Baseline's Regex List, gains and that the 200-character limit of `dns` leaves out of
// the build.
func checkRegexes(before, after map[string]map[string]any) []FieldError {
	if after["dns"]["regexCap"] != true {
		return nil
	}
	was := map[any]map[string]any{}
	for _, p := range items(before["policy/clients"], "policies") {
		was[p["id"]] = p
	}
	errs := refusedRegexes(before["policy/dnsbl"], after["policy/dnsbl"], "regexList", "policy/dnsbl.")
	for i, p := range items(after["policy/clients"], "policies") {
		for _, list := range []string{"permitRegex", "denyRegex"} {
			errs = append(errs, refusedRegexes(was[p["id"]], p, list, fmt.Sprintf("policy/clients.policies[%d].", i))...)
		}
	}
	return errs
}

// refusedRegexes refuses each pattern of list that after has, before has not, and the length limit leaves out.
func refusedRegexes(before, after map[string]any, list, prefix string) []FieldError {
	held := map[string]bool{} // by pattern: a description is no part of it
	for _, line := range texts(before, list, "pattern") {
		held[regexPattern(line)] = true
	}
	var errs []FieldError
	for i, line := range texts(after, list, "pattern") {
		if held[regexPattern(line)] {
			continue
		}
		if why := regexRefusal(line, true); why != nil {
			errs = append(errs, at(fmt.Sprintf("%s%s[%d].pattern", prefix, list, i), why))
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
				errs = append(errs, at(fmt.Sprintf("policy/clients.policies[%d].dnsblGroups[%d].group", i, j),
					dnsblGroupInUse.With(p["name"], g)))
			}
		}
	}
	there := func(values map[string]map[string]any) []string {
		return slices.Concat(texts(values["feeds/dnsbl"], "groups", "name"), texts(values["schedule"], "categoryProviders", "title"))
	}
	was, now, held := there(before), there(after), texts(before["policy/clients"], "policyOnlyGroups", "group")
	for i, g := range texts(after["policy/clients"], "policyOnlyGroups", "group") {
		if gone := slices.Contains(held, g) && !slices.Contains(was, g); !gone && !slices.Contains(now, g) {
			errs = append(errs, at(fmt.Sprintf("policy/clients.policyOnlyGroups[%d].group", i), unknownDNSBLGroup.With(g)))
		}
	}
	return errs
}
