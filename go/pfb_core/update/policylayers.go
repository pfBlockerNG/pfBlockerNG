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
	on := settings.DNSBLGroups(snap["feeds/dnsbl"], snap["schedule"])
	config := settings.ClientPolicies(clients)
	config.DNSBLGroups = on
	policies.Clients, _ = json.Marshal(config) // names and flags alone: it cannot fail
	for _, p := range rows(clients["policies"]) {
		if !settingBool(p, "enabled") {
			continue
		}
		id := settingText(p, "id")
		issue := func(code, format string, args ...any) {
			issues = append(issues, apply.Issue{Resource: "policy/" + id, Stage: "apply", Code: code, Message: fmt.Sprintf(format, args...)})
		}
		if settingBool(p, "bypassAll") {
			policies.Layers = append(policies.Layers, decider.Layer{ID: id, Bypass: true})
			continue
		}
		groups := settingItems(p["dnsblGroups"], "group")
		if i := slices.IndexFunc(groups, func(name string) bool { return !on[name] }); i >= 0 {
			issue("policy_group_missing", "the Group Policy %q does not apply: the DNSBL group %q, which it uses, does not exist or is disabled",
				settingText(p, "name"), groups[i])
			continue
		}
		l := decider.Layer{ID: id, Deny: settingItems(p["deny"], "domain"), PermitRegex: settingItems(p["permitRegex"], "pattern"),
			DNS: maps.Clone(dns), Policy: maps.Clone(policy),
			Set: dnsbl.Set{BuiltinLogFlag: mechanismFlag(settingText(p, "logging")), PSL: set.PSL, Whitelist: settingItems(p["permit"], "domain"),
				TLDWildcard: settingBool(p, "tldWildcard"), TLDExclusions: settingItems(p["tldExclusions"], "domain"), Top1mEnabled: settingBool(p, "top1m")}}
		if l.Set.Top1mEnabled {
			var err error
			if l.Set.Top1m, err = feedfetch.Top1MDomains(feedfetch.Top1MWhitelistConfig{DBDir: s.ListDir, Provider: settingText(snap["extras"], "top1mProvider"),
				Inclusions: settingItems(p["top1mInclusions"], "tld"), Count: num(p, "top1mCount")}); err != nil {
				issue("policy_top1m_missing", "the Group Policy %q has no TOP1M list, and blocks what it would permit: %s", settingText(p, "name"), oneLine(err))
			}
		}
		for _, f := range set.Feeds {
			if of(groups)(f) {
				f.Top1m = l.Set.Top1mEnabled && f.Provenance != "user" // the policy's own switch, for all its groups but not for what an administrator listed
				l.Set.Feeds = append(l.Set.Feeds, f)
			}
		}
		l.Set.SafeSearch, _ = s.safeSearch(p) // a host it refuses is one of the package's lists, reported for Baseline
		for _, name := range []string{"tldWildcard", "idnMode", "idnBlockMalicious", "idnEscalateSuspicious", "cnameValidation", "noAaaaList"} {
			l.DNS[name] = p[name]
		}
		l.DNS["noAaaa"], l.DNS["groupPolicy"] = true, false
		l.Policy["regex"], l.Policy["regexList"] = true, p["denyRegex"]
		l.Policy["tldAllow"], l.Policy["tldAllowGtld"] = true, p["tldAllow"]
		for _, bucket := range []string{"tldAllowCctld", "tldAllowItld", "tldAllowBgtld"} {
			l.Policy[bucket] = []any{}
		}
		policies.Layers = append(policies.Layers, l)
	}
	return base, policies, issues
}

// safeSearch is the SafeSearch table of p, policy/dnsbl or a Group Policy.
func (s DNSBLSet) safeSearch(p map[string]any) ([]dnsbl.SafeSearch, []string) {
	return dnsbl.SafeSearchTable(s.SafeSearchDir, dnsbl.SafeSearchPolicy{Enable: settingBool(p, "safeSearch"),
		YouTube: settingText(p, "safeSearchYoutube"), DoH: settingBool(p, "safeSearchDoh"), DoHList: settingItems(p["safeSearchDohList"], "host")})
}
