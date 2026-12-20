package update

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// policyLayers splits set, everything the Update published, into what Baseline decides by, which is all but the groups that serve only
// policies, and the Group Policies: who they apply to, and a layer for each that is on (issue #1621). A policy that names a group that is not on gets no layer.
func (s DNSBLSet) policyLayers(snap map[string]map[string]any, set dnsbl.Set) (base dnsbl.Set, policies decider.Policies, issues []apply.Issue) {
	clients, dns, policy := snap["policy/clients"], snap["dns"], snap["policy/dnsbl"]
	of := func(groups []string) func(dnsbl.Feed) bool {
		return func(f dnsbl.Feed) bool {
			return slices.ContainsFunc(groups, func(name string) bool { return f.Group == "DNSBL_"+name })
		}
	}
	base = set
	base.Feeds = slices.DeleteFunc(slices.Clone(set.Feeds), of(settingItems(clients["policyOnlyGroups"], "group")))
	groupsOn := settings.DNSBLGroups(snap["feeds/dnsbl"], snap["schedule"])
	config := settings.ClientPolicies(clients)
	config.DNSBLGroups = groupsOn
	policies.Clients, _ = json.Marshal(config) // names and flags alone: it cannot fail
	for _, p := range rows(clients["policies"]) {
		if !settingBool(p, "enabled") {
			continue
		}
		id := settingText(p, "id")
		issue := func(code string, params map[string]any, format string, args ...any) {
			issues = append(issues, apply.Issue{Resource: "policy/" + id, Stage: "apply", Code: code, Message: fmt.Sprintf(format, args...), Params: params})
		}
		if settingBool(p, "bypassAll") {
			policies.Layers = append(policies.Layers, decider.Layer{ID: id, Bypass: true})
			continue
		}
		groups := settingItems(p["dnsblGroups"], "group")
		if i := slices.IndexFunc(groups, func(name string) bool { return !groupsOn[name] }); i >= 0 {
			issue("policy_group_missing", map[string]any{"policy": settingText(p, "name"), "group": groups[i]}, "the Group Policy %q does not apply: the DNSBL group %q, which it uses, does not exist or is disabled",
				settingText(p, "name"), groups[i])
			continue
		}
		on := func(feature string) bool { return settingText(p, feature) == "on" }
		l := decider.Layer{ID: id, Deny: settingItems(p["deny"], "domain"), PermitRegex: settingItems(p["permitRegex"], "pattern"),
			DNS: maps.Clone(dns), Policy: maps.Clone(policy),
			Set: dnsbl.Set{BuiltinLogFlag: mechanismFlag(settingText(p, "logging")), PSL: set.PSL, Whitelist: settingItems(p["permit"], "domain"),
				TLDWildcard: set.TLDWildcard, TLDExclusions: set.TLDExclusions, Top1mEnabled: on("top1m")}}
		if settingText(p, "tldWildcard") != settings.FallThrough {
			l.Set.TLDWildcard, l.Set.TLDExclusions = on("tldWildcard"), settingItems(p["tldExclusions"], "domain")
		}
		for feature, bit := range policyFeatures {
			if mode := settingText(p, feature); mode == "off" || mode == "Disable" {
				l.Off |= bit
			}
		}
		if l.Set.Top1mEnabled {
			var err error
			if l.Set.Top1m, err = feedfetch.Top1MDomains(feedfetch.Top1MWhitelistConfig{DBDir: s.ListDir, Provider: settingText(snap["extras"], "top1mProvider"),
				Inclusions: settingItems(p["top1mInclusions"], "tld"), Count: num(p, "top1mCount")}); err != nil {
				issue("policy_top1m_missing", map[string]any{"policy": settingText(p, "name")}, "the Group Policy %q has no TOP1M list, and blocks what it would permit: %s", settingText(p, "name"), oneLine(err))
			}
		}
		for _, f := range set.Feeds {
			if of(groups)(f) {
				f.Top1m = false // a Group Policy permits what its own TOP1M list has, whatever its groups say
				l.Set.Feeds = append(l.Set.Feeds, f)
			}
		}
		l.Set.SafeSearch, _ = s.safeSearch(on("safeSearch"), on("safeSearchDoh"), p) // a host it refuses is one of the package's lists, reported for Baseline
		for _, name := range []string{"idnMode", "idnBlockMalicious", "idnEscalateSuspicious", "noAaaaList"} {
			l.DNS[name] = p[name]
		}
		if p["idnMode"] == settings.FallThrough {
			l.DNS["idnMode"] = "off"
		}
		l.DNS["tldWildcard"], l.DNS["cnameValidation"], l.DNS["noAaaa"], l.DNS["groupPolicy"] = l.Set.TLDWildcard, on("cnameValidation"), on("noAaaa"), false
		l.Policy["regex"], l.Policy["regexList"] = on("regex"), p["denyRegex"]
		l.Policy["tldAllow"], l.Policy["tldAllowGtld"] = on("tldAllow"), p["tldAllowList"]
		for _, bucket := range []string{"tldAllowCctld", "tldAllowItld", "tldAllowBgtld"} {
			l.Policy[bucket] = []any{}
		}
		policies.Layers = append(policies.Layers, l)
	}
	return base, policies, issues
}

// policyFeatures are the features that a Group Policy can turn off for the layers after it.
var policyFeatures = map[string]decider.Features{"noAaaa": decider.FeatureNoAAAA, "safeSearch": decider.FeatureSafeSearch, "safeSearchYoutube": decider.FeatureYouTube,
	"safeSearchDoh": decider.FeatureDoH, "tldAllow": decider.FeatureTLDAllow, "idnMode": decider.FeatureIDN, "cnameValidation": decider.FeatureCNAME,
	"top1m": decider.FeatureTop1m, "regex": decider.FeatureRegex}

// safeSearch is the SafeSearch table of p, policy/dnsbl or a Group Policy, where the two switches are on or off.
func (s DNSBLSet) safeSearch(on, doh bool, p map[string]any) ([]dnsbl.SafeSearch, []string) {
	return dnsbl.SafeSearchTable(s.SafeSearchDir, dnsbl.SafeSearchPolicy{Enable: on, YouTube: settingText(p, "safeSearchYoutube"), DoH: doh,
		DoHList: settingItems(p["safeSearchDohList"], "host")})
}
