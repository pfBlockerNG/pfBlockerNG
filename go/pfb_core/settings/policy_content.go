package settings

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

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
// and in every policy after it, Baseline included; its list says something only while it is on.
func policyContentFields() []Field {
	return []Field{
		stringList("dnsblGroups", "group", clientName), // of feeds/dnsbl, or the title of a Blacklist category provider
		feature("tldWildcard"),                         // falling through, the policy's groups are as Baseline's: no later layer builds them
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
	}
}

// feature is a feature that a policy can switch.
func feature(name string) Field {
	return Field{Name: name, Type: TypeEnum, Default: FallThrough, Enum: []string{FallThrough, "on", "off"}}
}

// policyDecides reports whether a policy has something that decides, Bypass all aside.
func policyDecides(p map[string]any) bool {
	// On for CNAME Validation and either setting of Wildcard Blocking only say how a rule counts
	return len(p["dnsblGroups"].([]any)) > 0 || p["cnameValidation"] == "off" || p["ztaExempt"] != "" ||
		slices.ContainsFunc([]string{"ztaMode", "tldAllow", "top1m", "idnMode", "noAaaa", "safeSearch", "safeSearchYoutube", "safeSearchDoh"},
			func(feature string) bool { return p[feature] != FallThrough })
}

// checkPolicyContent refuses a policy that bypasses all and decides something too, and a feature that is on with nothing in its list.
func checkPolicyContent(p map[string]any) []FieldError {
	if p["bypassAll"] == true {
		if policyDecides(p) {
			return []FieldError{at("bypassAll", bypassAllAlone.With())}
		}
		return nil
	}
	var errs []FieldError
	for _, f := range []struct {
		feature, list string
		required      reason.Kind
	}{{"tldAllow", "tldAllowList", tldAllowTLDRequired}, {"top1m", "top1mInclusions", topListTLDRequired},
		{"noAaaa", "noAaaaList", noAaaaDomainRequired}, {"safeSearchDoh", "safeSearchDohList", dohServerRequired}} {
		if p[f.feature] == "on" && len(p[f.list].([]any)) == 0 {
			errs = append(errs, at(f.list, f.required.With()))
		}
	}
	return errs
}

// checkPoliciesDecide refuses a change after which a policy decides nothing. One that decided nothing before is no reason to refuse: a load
// takes the rules once typed in a policy away (issue #6162), and a policy may have had nothing else.
func checkPoliciesDecide(before, after map[string]map[string]any) []FieldError {
	nothing := func(p map[string]any) bool { return p["bypassAll"] != true && !policyDecides(p) }
	idle := map[any]bool{}
	for _, p := range items(before["policy/clients"], "policies") {
		idle[p["id"]] = nothing(p)
	}
	var errs []FieldError
	for i, p := range items(after["policy/clients"], "policies") {
		if nothing(p) && !idle[p["id"]] {
			errs = append(errs, at(fmt.Sprintf("policy/clients.policies[%d].dnsblGroups", i), policyDecidesNothing.With()))
		}
	}
	return errs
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

// DNSBLGroups are the DNSBL groups that are on, as a Group Policy names them.
func DNSBLGroups(feeds map[string]any) map[string]bool {
	on := map[string]bool{}
	for _, g := range items(feeds, "groups") {
		if g["action"] == "unbound" {
			on[g["name"].(string)] = true
		}
	}
	return on
}

// checkRegexes refuses a pattern that Baseline's Regex List gains and that the 200-character limit of `dns` leaves out of the build.
func checkRegexes(before, after map[string]map[string]any) []FieldError {
	if after["dns"]["regexCap"] != true {
		return nil
	}
	return refusedRegexes(before["policy/dnsbl"], after["policy/dnsbl"], "regexList", "policy/dnsbl.")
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
	on := DNSBLGroups(before["feeds/dnsbl"])
	for _, p := range items(before["policy/clients"], "policies") {
		for _, g := range texts(p, "dnsblGroups", "group") {
			broken[reference{p["id"].(string), g}] = !on[g]
		}
	}
	on = DNSBLGroups(after["feeds/dnsbl"])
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
		return texts(values["feeds/dnsbl"], "groups", "name")
	}
	was, now, held := there(before), there(after), texts(before["policy/clients"], "policyOnlyGroups", "group")
	for i, g := range texts(after["policy/clients"], "policyOnlyGroups", "group") {
		if gone := slices.Contains(held, g) && !slices.Contains(was, g); !gone && !slices.Contains(now, g) {
			errs = append(errs, at(fmt.Sprintf("policy/clients.policyOnlyGroups[%d].group", i), unknownDNSBLGroup.With(g)))
		}
	}
	return errs
}
