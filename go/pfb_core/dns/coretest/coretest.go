// Package coretest is the settings of a Core that holds the defaults with DNSBL and pfB-DNS on, as the dns and policy/dnsbl projections pfB-DNS reads,
// for the tests of the DNSBL decider and of the Update worker's snapshot.
package coretest

// Settings is the dns and policy/dnsbl values of that Core, with the fields pfB-DNS reads.
func Settings() (dns, policy map[string]any) {
	dns = map[string]any{
		"replyLogging": true, "pslIncludePrivate": true, "idnBlockMalicious": true, "tldWildcard": false, "pslAllowPrivate": false,
		"idnEscalateSuspicious": false, "cnameValidation": false, "control": false, "controlLegacy": false, "regexCap": false,
		"metricsClientIp": false, "pslFeedPrivatePolicy": "honor", "pslFeedIcannPolicy": "honor", "idnMode": "off",
		"decisionCacheMax": int64(10000), "noAaaa": false, "noAaaaList": []any{}, "groupPolicy": false, "groupPolicyBypassList": []any{},
		"pfbDnsEnabled": true,
	}
	policy = map[string]any{
		"enabled": true, "tldAllow": false, "tldAllowGtld": []any{}, "tldAllowCctld": []any{}, "tldAllowItld": []any{},
		"tldAllowBgtld": []any{}, "regex": false, "regexList": []any{},
	}
	return dns, policy
}
