package decider

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// fields reads one projection's values, keeping the first fault.
type fields struct {
	where string
	v     map[string]any
	err   error
}

func (f *fields) fail(name, want string) {
	if f.err == nil {
		f.err = fmt.Errorf("%s.%s is not %s", f.where, name, want)
	}
}

func (f *fields) flag(name string) bool {
	b, ok := f.v[name].(bool)
	if !ok {
		f.fail(name, "a bool")
	}
	return b
}

func (f *fields) text(name string) string {
	s, ok := f.v[name].(string)
	if !ok {
		f.fail(name, "a string")
	}
	return s
}

func (f *fields) count(name string) int64 {
	switch n := f.v[name].(type) {
	case int64: // Core's settings store, which the Update worker reads
		return n
	case float64:
		if n == float64(int64(n)) {
			return int64(n)
		}
	}
	f.fail(name, "an integer")
	return 0
}

// list is the key of each item of a list value.
func (f *fields) list(name, key string) []string {
	items, ok := f.v[name].([]any)
	if !ok {
		f.fail(name, "a list")
	}
	var out []string
	for _, item := range items {
		m, _ := item.(map[string]any)
		s, ok := m[key].(string)
		if !ok || strings.ContainsAny(s, "\r\n") {
			f.fail(name, "a list of single-line "+key+" items")
		}
		out = append(out, s)
	}
	return out
}

// settingsFromProjections is the settings and the settings' tables (user regex, noAAAA, Group Policy bypass) the dns and
// policy/dnsbl projections give, with the statistics databases in statsDir. Core's settings store has validated the values; a
// value read that is missing or of another type is an error.
func (m *pfbUnbound) settingsFromProjections(dns, policy map[string]any, statsDir string) (*pfbSettings, *snapshot, error) {
	if dns == nil || policy == nil {
		return nil, nil, errors.New("the dns or policy/dnsbl projection is missing")
	}
	d, p := &fields{where: "dns", v: dns}, &fields{where: "policy/dnsbl", v: policy}
	set, tables := newModuleSettings(statsDir), newSnapshot()
	set.pythonEnable = true // false only for a module whose settings did not read
	set.metricsClientIp = d.flag("metricsClientIp")
	set.pythonReply = d.flag("replyLogging")
	set.pythonTldWildcard = d.flag("tldWildcard")
	set.pslIncludePrivate = d.flag("pslIncludePrivate")
	set.pslAllowPrivate = d.flag("pslAllowPrivate")
	set.pslFeedPrivatePolicy = d.text("pslFeedPrivatePolicy")
	set.pslFeedIcannPolicy = d.text("pslFeedIcannPolicy")
	set.idnMode = IdnMode(d.text("idnMode"))
	set.pythonIdnBlockMalicious = d.flag("idnBlockMalicious")
	set.pythonIdnEscalateSuspicious = d.flag("idnEscalateSuspicious")
	set.decisiondbMax = d.count("decisionCacheMax")
	set.pythonCname = d.flag("cnameValidation")
	set.pythonControl = d.flag("control")
	set.pythonControlLegacy = set.pythonControl && d.flag("controlLegacy")
	set.regexCap = d.flag("regexCap")

	var tlds []string
	for _, bucket := range []string{"tldAllowGtld", "tldAllowCctld", "tldAllowItld", "tldAllowBgtld"} {
		tlds = append(tlds, p.list(bucket, "tld")...)
	}
	if p.flag("tldAllow") && len(tlds) > 0 { // with no TLD selected it stays off (issue #713)
		set.tldAllow = true
		for _, tld := range tlds {
			set.tldAllowList = append(set.tldAllowList, pysem.Lower(tld)) // issue #720
		}
	}
	var patterns []string
	if _, policy := p.v["regex"]; policy && p.flag("regex") { // a Group Policy's; Baseline has none
		patterns = p.list("regexList", "pattern")
	}
	if domains := d.list("noAaaaList", "domain"); d.flag("noAaaa") && len(domains) > 0 {
		set.noAAAADB = true
		for _, domain := range domains {
			name, wildcard := strings.CutPrefix(domain, ".")
			name = strings.TrimRight(name, ".") // a domain with and without its dot can both be there: the wildcard covers either
			tables.noAAAADB[name] = wildcard || tables.noAAAADB[name]
		}
	}
	bypass := d.list("groupPolicyBypassList", "cidr")
	if !d.flag("groupPolicy") {
		bypass = nil
	}
	if err := cmp.Or(d.err, p.err); err != nil {
		return nil, nil, err
	}

	// The caps on each rule's program and the opt-in length cap apply to the user's patterns, which no one vetted.
	userRegex := dnsblCompileUserRegex(loadUserRegexEntries(strings.Join(patterns, "\n")), set.regexCap)
	regexDBUpdate(tables.userRegexDB, userRegex)
	m.loadGpBypassList(bypass, &set, tables)
	set.pythonBlacklist = set.idnMode != IdnModeOff || set.tldAllow || userRegex.len() > 0
	return &set, tables, nil
}
