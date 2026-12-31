package settings

import (
	"encoding/json"
	"slices"
)

// policyIPProjection is settings/policy/ip (issue #4031): the IP policy the Update loop applies after the feeds are downloaded, as the
// Outpost reads it from its configuration: deduplication and aggregation, the three Reputation passes with their limits, and what
// to do with the country lists. The Outpost lists each list entry once and only the ones below; Core
// still refuses the rest, as it does not trust a backend. tests/core/fixtures/settings_policy_ip_parity.json is the parity fixture.
func policyIPProjection() Projection {
	limit := func(name string) Field {
		return Field{Name: name, Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(50))} // 0: no limit set
	}
	return Projection{ID: "policy/ip", Fields: []Field{
		{Name: "dedup", Type: TypeBool, Default: false},
		{Name: "aggregate", Type: TypeBool, Default: false},
		{Name: "killStates", Type: TypeBool, Default: false}, // an Update that loaded its sets ends the connections of listed addresses
		{Name: "max", Type: TypeBool, Default: false},
		limit("maxLimit"),
		{Name: "pMax", Type: TypeBool, Default: false},
		limit("pMaxLimit"),
		{Name: "dMax", Type: TypeBool, Default: false},
		limit("dMaxLimit"),
		{Name: "countryWhitelistAction", Type: TypeEnum, Default: "ignore", Enum: []string{"ignore", "match"}},
		{Name: "countryBlacklistAction", Type: TypeEnum, Default: "none", Enum: []string{"none", "block", "match"}},
		stringList("countryWhitelist", "code", `^[A-Z][A-Z0-9]$`),
		stringList("etBlock", "category", `^ET_[A-Za-z0-9_]+$`),
		stringList("etMatch", "category", `^ET_[A-Za-z0-9_]+$`),
		// The Uber aggregate selection gen/pfb_agg_types (ADR-11), derived: the Outpost answers it and ignores it on a write.
		// tests/core/fixtures/settings_aggregate_types_parity.json is its parity fixture.
		stringList("aggregates", "class", `^(?:deny|permit|match|native)$`),
	}, Retired: []string{"suppressionV4", "suppressionV6"}} // #6162
}

// stringList is a list field of objects holding one string, listed once, that matches pattern.
func stringList(name, item, pattern string) Field {
	return Field{Name: name, Type: TypeList, Default: []any{}, Key: item,
		Items: []Field{{Name: item, Type: TypeString, Default: "", Pattern: pattern}}}
}

// blockFields are how a blocked name is answered, and whether the block is logged (issue #6583). "null" is the null address.
func blockFields() []Field {
	return []Field{
		{Name: "blockResponse", Type: TypeEnum, Default: "null", Enum: []string{"null", "nxdomain", "nodata"}},
		{Name: "logBlocks", Type: TypeBool, Default: true},
	}
}

// formerLogging is each value of the one field `logging` that blockFields had before #6583, with theirs as JSON. "enabled" is the VIP response, which #4053 removed.
var formerLogging = map[string]map[string]string{
	"disabled_log": {"blockResponse": `"null"`, "logBlocks": "true"},
	"disabled":     {"blockResponse": `"null"`, "logBlocks": "false"},
	"nxdomain_log": {"blockResponse": `"nxdomain"`, "logBlocks": "true"},
	"nxdomain":     {"blockResponse": `"nxdomain"`, "logBlocks": "false"},
	"nodata_log":   {"blockResponse": `"nodata"`, "logBlocks": "true"},
	"nodata":       {"blockResponse": `"nodata"`, "logBlocks": "false"},
	"enabled":      {"blockResponse": `"null"`, "logBlocks": "true"},
}

// splitLogging makes blockFields from `logging`, but for one that is there already.
func splitLogging(values, stored map[string]json.RawMessage) {
	var old string
	if json.Unmarshal(values["logging"], &old) != nil || !holds(stored["logging"], old) || formerLogging[old] == nil {
		return
	}
	delete(values, "logging")
	for name, v := range formerLogging[old] {
		if _, ok := values[name]; !ok {
			values[name] = json.RawMessage(v)
		}
	}
}

// policyDNSBLProjection is settings/policy/dnsbl (issue #4031): the DNSBL build policy the Update loop applies, as the Outpost reads it
// from its configuration: the switch, TOP1M, the TLD Exclusion List, TLD Allow, SafeSearch and the DNSBL-IP
// action, and how blocks are answered and logged, which the Outpost derives from them and from its groups. A list holds each entry once, lower case where the Outpost
// lowers it, and only entries the Outpost can store in one line; Core still refuses the rest, as it does not trust a backend. The last
// three fields are derived: the Outpost answers them and ignores what a client sends back.
// tests/core/fixtures/settings_policy_dnsbl_parity.json is the parity fixture.
func policyDNSBLProjection() Projection {
	return Projection{ID: "policy/dnsbl", Upgrade: splitLogging, Fields: slices.Concat([]Field{
		{Name: "enabled", Type: TypeBool, Default: false},
		{Name: "top1m", Type: TypeBool, Default: false},
		top1mCount(),
		stringList("top1mInclusions", "tld", `^[A-Za-z0-9_-]+$`),
		stringList("tldExclusions", "domain", lowerToken),
		{Name: "tldAllow", Type: TypeBool, Default: false},
		stringList("tldAllowGtld", "tld", listToken),
		stringList("tldAllowCctld", "tld", listToken),
		stringList("tldAllowItld", "tld", listToken),
		stringList("tldAllowBgtld", "tld", listToken),
		{Name: "safeSearch", Type: TypeBool, Default: false},
		safeSearchYoutube(),
		{Name: "safeSearchDoh", Type: TypeBool, Default: false},
		stringList("safeSearchDohList", "host", listToken),
		{Name: "dnsblIpAction", Type: TypeEnum, Default: "Disabled", Enum: ipActions},
	}, blockFields(), []Field{
		{Name: "groups", Type: TypeList, Default: []any{}, Key: "name", Upgrade: splitLogging, Items: slices.Concat([]Field{
			{Name: "name", Type: TypeString, Default: "", Pattern: word},
		}, blockFields(), []Field{
			{Name: "primary", Type: TypeBool, Default: false},
			{Name: "top1mFilter", Type: TypeBool, Default: false},
		})},
	}), Retired: []string{"blacklistLogging", "whitelist", "tldBlacklist", "regex", "regexList"}} // #6119; the lists: #6162
}

func top1mCount() Field {
	return Field{Name: "top1mCount", Type: TypeInt, Default: int64(1000), Min: new(int64(1)), Max: new(int64(1000000))}
}

func safeSearchYoutube() Field {
	return Field{Name: "safeSearchYoutube", Type: TypeEnum, Default: "Disable", Enum: []string{"Disable", "Moderate", "Strict"}}
}
