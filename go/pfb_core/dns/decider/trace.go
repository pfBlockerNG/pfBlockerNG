package decider

import (
	"net/netip"
	"slices"
	"strings"
)

// Trace is how one hypothetical query is decided (issue #4299): by the code, the snapshot and the settings that answer clients, without
// a log row, a counter or an entry in the decision cache.
type Trace struct {
	Reply       []byte
	Generation  int64  // of the DNSBL snapshot, the settings and the unlocks that decided
	Clients     []byte // Policies.Clients of that snapshot
	NoModule    bool   // the decider has no DNSBL: nothing below is set
	Unbuilt     string // why no snapshot is loaded; "" when one is
	BlockingOff bool   // DNSBL Control switched blocking off
	Bypass      string // BypassList or BypassControl: no layer applies to the client
	Control     bool   // a DNS-TXT control command (deprecated), which a trace does not run: the Reply is not the client's
	Layers      []LayerTrace
	Validated   bool         // CNAME Validation is on in a layer that Unbound's answer reached
	Aliases     []AliasTrace // the CNAME targets of the answer that a layer judged, layer by layer
	Bypassed    Decided      // by a policy that bypasses all, or by Bypass: what decides where no layer before it does
	Decided     Decided
}

// Why a client is bypassed: the settings' list, or a DNSBL Control command.
const (
	BypassList    = "list"
	BypassControl = "control"
)

// Decided is what decided the answer, or permitted an alias: noaaaa, block, safesearch, permit or bypass. All is "" where nothing did.
type Decided struct {
	Policy string `json:"policy"`           // "" is Baseline
	Action string `json:"action,omitempty"` // "" is nothing
	Rule   string `json:"rule,omitempty"`
}

// Override names the winning layer that beat a non-deciding blocked layer, and why ("strength" or "order").
type Override struct {
	Policy string `json:"policy"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason"`
}

// LayerTrace is what one layer says of the name asked, before Unbound is asked. The one with an Action decided: a stronger rule of a later
// layer beats Blocked and Permit of one before it (evaluate).
type LayerTrace struct {
	Decided
	NameTrace
	OverriddenBy *Override    `json:"overriddenBy,omitempty"` // set when Blocked && Action == "" and another layer decided
	Redirect     string       `json:"redirect,omitempty"`     // of safesearch: the address or the name that the client is sent to
	Feature      string       `json:"feature,omitempty"`      // of safesearch: the setting that is on, as OffFeature names it
	Off          []OffFeature `json:"off,omitempty"`          // what this layer has on and skipped, as a policy before it turned it off
}

// AliasTrace is what one layer says of a CNAME target.
type AliasTrace struct {
	Policy string `json:"policy"` // "" is Baseline
	Name   string `json:"name"`
	NameTrace
}

// NameTrace is what the lists of a layer say of a name.
type NameTrace struct {
	Match        *Match `json:"match,omitempty"` // the block entry that lists it, whether it is blocked or not
	Blocked      bool   `json:"blocked,omitempty"`
	Permit       string `json:"permit,omitempty"`       // the rule that allows it
	Strength     int    `json:"strength,omitempty"`     // of its block or its permit without the administrator's temporary ones: StrengthFeed to StrengthUser
	StrengthName string `json:"strengthName,omitempty"` // "feed" or "user"
	Temporary    string `json:"temporary,omitempty"`    // "unlock" or "lock": without the administrator's, the layer would say otherwise
	Lock         string `json:"lock,omitempty"`         // the domain whose lock beats every allow of a blocked name: the name itself, one above it, or an alias's first name
	Alert        *Match `json:"alert,omitempty"`        // an IDN alert, which blocks nothing: Entry is the name with what it looks like
}

// Match is one entry of a DNSBL group.
type Match struct {
	Entry string `json:"entry"` // the domain listed, with a leading dot for a policy's Deny of a subtree, or the name that a pattern or a setting matched
	Feed  string `json:"feed"`
	Group string `json:"group"`
}

// OffFeature is a feature that Policy turned off for the layers after it.
type OffFeature struct {
	Feature string `json:"feature"`
	Policy  string `json:"policy"`
}

// featureNames are the Features by the names of a Group Policy's settings (policyFeatures in pfb_core/update).
var featureNames = []struct {
	bit  Features
	name string
}{{FeatureNoAAAA, "noAaaa"}, {FeatureSafeSearch, "safeSearch"}, {FeatureYouTube, "safeSearchYoutube"}, {FeatureDoH, "safeSearchDoh"},
	{FeatureTLDAllow, "tldAllow"}, {FeatureIDN, "idnMode"}, {FeatureCNAME, "cnameValidation"}, {FeatureTop1m, "top1m"}, {FeatureRegex, "regex"}}

// Trace is Resolve, on the snapshot served now, for a client whose policies are what policiesOf says, and "" for no client, which gets
// Baseline's alone. The reply is that of a TCP client, whole. fwd is asked what Resolve would ask Unbound; without a reply of it the trace
// ends as a query does.
func (f *Frontend) Trace(wire []byte, clientIP string, fwd func(wire []byte) []byte, policiesOf func(clients []byte, client netip.Addr) []string) Trace {
	silent := newFrontend(nil)
	silent.silent = true
	t := Trace{NoModule: f.module == nil}
	if m := f.module; m != nil {
		silent.module = &pfbUnbound{decisionDB: newLruCache[*decision](0), regexRuntime: &regexRuntime{timedSearch: m.regexRuntime.timedSearch},
			rcodeDB: m.rcodeDB, held: &Held{}, policiesOf: policiesOf, trace: &t}
		silent.module.retired.Store(true) // it writes no row and runs no control command
		snap := m.snapshot.Load()
		silent.module.snapshot.Store(snap)
		t.Generation, t.Clients, t.Unbuilt, t.BlockingOff = snap.gen, snap.clients, snap.dnsblUnbuilt, snap.settings.dnsblDisabled
	}
	t.Reply = silent.Resolve(wire, clientIP, fwd, "TCP", "", "")
	return t
}

// begin starts a pass over q's layers: the first before Unbound is asked, each later one with its answer. The last one decides.
func (t *Trace) begin(q *layerQuery) {
	qstate := q.qstate
	if q.unresolved() {
		if by := qstate.by; by.action != "" {
			t.Bypassed = Decided{Policy: by.policyID, Action: by.action}
		}
		if gpBypassed(qstate.snap, qstate) {
			listed := *qstate.snap
			listed.gpListDB = qstate.snap.gpConfigured
			t.Bypassed.Action, t.Bypass = "bypass", BypassControl
			if gpBypassed(&listed, qstate) {
				t.Bypass = BypassList
			}
		}
	}
	t.Decided, t.Aliases = t.Bypassed, nil
}

// verdict writes down what decided.
func (t *Trace) verdict(q *layerQuery, v verdict) {
	layers := q.qstate.layers
	if v.aliasRule != "" && t.Decided.Action != "bypass" {
		t.Decided = Decided{layers[v.alias].snap.policyID, "permit", v.aliasRule}
	}
	if v.action == "" {
		return
	}
	t.Decided = Decided{layers[v.layer].snap.policyID, v.action, v.rule}
	if v.action == "block" {
		t.Decided.Rule = v.dnsbl.bEval
	}
	if !q.unresolved() {
		return
	}
	lt := &t.Layers[v.layer]
	lt.Decided = t.Decided
	winnerPolicy := t.Decided.Policy
	if winnerPolicy == "" {
		winnerPolicy = "group-policy.dnsbl.baseline"
	}
	for i := range t.Layers {
		if i == v.layer || !t.Layers[i].Blocked || t.Layers[i].Action != "" {
			continue
		}
		reason := "order"
		if lt.Strength > t.Layers[i].Strength {
			reason = "strength"
		}
		t.Layers[i].OverriddenBy = &Override{Policy: winnerPolicy, Rule: t.Decided.Rule, Reason: reason}
	}
	if v.action == "safesearch" {
		switch lt.Redirect = v.safe.a; {
		case v.safe.a == "nxdomain":
			lt.Redirect = ""
		case v.safe.a == "cname" || q.qType == RR_TYPE_AAAA:
			lt.Redirect = v.safe.aaaa
		}
		for _, f := range featureNames {
			if f.bit == listFeatures[v.safe.list] {
				lt.Feature = f.name
			}
		}
	}
}

// alias writes down what q's layer i says of a CNAME target.
func (t *Trace) alias(m *pfbUnbound, q *layerQuery, i int, name string, d *dnsblDecision) {
	l := &q.qstate.layers[i]
	t.Aliases = append(t.Aliases, AliasTrace{l.snap.policyID, name, m.nameTrace(q, l, name, d)})
}

// layer writes down what q's layer i says of the name asked: d, or nil where it does not judge it.
func (t *Trace) layer(m *pfbUnbound, q *layerQuery, i int, d *dnsblDecision) {
	l := &q.qstate.layers[i]
	if !q.unresolved() {
		t.Validated = t.Validated || l.snap.settings.pythonCname && l.off&FeatureCNAME == 0
		return
	}
	lt := LayerTrace{Decided: Decided{Policy: l.snap.policyID}}
	if d != nil && !m.exactOnly(q, l) {
		lt.NameTrace = m.nameTrace(q, l, q.name, d)
	}
	off := l.off & l.snap.has()
	for _, f := range featureNames {
		if off&f.bit == 0 {
			continue
		}
		by := slices.IndexFunc(q.qstate.layers, func(before queryLayer) bool { return before.snap.off&f.bit != 0 })
		lt.Off = append(lt.Off, OffFeature{f.name, q.qstate.layers[by].snap.policyID})
	}
	t.Layers = append(t.Layers, lt)
}

// nameTrace is d, which layer l said of a name of q: the one asked, or an alias.
func (m *pfbUnbound) nameTrace(q *layerQuery, l *queryLayer, name string, d *dnsblDecision) NameTrace {
	alias := name != q.name
	blocking := !q.qstate.snap.settings.dnsblDisabled
	t := NameTrace{Blocked: blocking && d.isFound && !d.inWhitelist, Permit: d.permit}
	if d.isFound {
		t.Match = &Match{d.bEval, d.feed, d.group}
		if d.groupOwner == PolicyDeny && d.groupOrigin == "builtin" && strings.HasPrefix(d.bType, "TLD") {
			t.Match.Entry = "." + d.bEval
		}
	}
	if a := d.idnAlert; a != nil && blocking && !t.Blocked {
		t.Alert = &Match{a.bEval, a.feed, a.group}
	}
	if d.inWhitelist && t.Permit == "" { // not by the layer's own Permits: here is what else allows it, an unlock included
		cfg, tables := m.config(l), l.snap.containers()
		tables.ownWhiteDB, tables.top1m = l.snap.whiteDB, nil // TOP1M permits in a policy only
		if _, t.Permit = layerPermit(name, cfg, tables); t.Permit == "" && alias {
			_, t.Permit = layerPermit(q.name, cfg, tables)
		}
	}

	lasting := *l.snap // without what is temporary
	lasting.whiteDB, lasting.lockDB = lasting.ownWhiteDB, nil
	tld := getTld(q.qstate)
	if alias {
		tld = getTldFromName(name)
	}
	was := evaluateDomain(name, q.name, tld, alias, m.config(&queryLayer{snap: &lasting, off: l.off, key: l.key}), lasting.containers())
	t.Strength = strengthOf(was.band)
	switch t.Strength {
	case StrengthFeed:
		t.StrengthName = "feed"
	case StrengthUser:
		t.StrengthName = "user"
	}
	switch {
	case d.inWhitelist && !was.inWhitelist:
		t.Temporary = "unlock"
	case d.inWhitelist != was.inWhitelist || (d.permit == "") != (was.permit == ""):
		t.Temporary = "lock"
	}
	if t.Blocked || t.Temporary == "lock" {
		if t.Lock = lockOf(name, l.snap.lockDB); t.Lock == "" && alias {
			t.Lock = lockOf(q.name, l.snap.lockDB)
		}
	}
	return t
}

// has is the features that s has on.
func (s *snapshot) has() (on Features) {
	set := func(bit Features, has bool) {
		if has {
			on |= bit
		}
	}
	set(FeatureNoAAAA, s.settings.noAAAADB)
	if s.settings.safeSearchDB {
		for _, e := range s.safeSearchDB {
			on |= listFeatures[e.list]
		}
	}
	set(FeatureTLDAllow, s.settings.tldAllow)
	set(FeatureIDN, s.settings.idnMode != IdnModeOff)
	set(FeatureCNAME, s.settings.pythonCname)
	set(FeatureTop1m, len(s.top1m)+len(s.top1mSpared) > 0)
	for _, e := range s.userRegexDB.items() {
		set(FeatureRegex, e.groupOwner == "DNSBL_Regex" && e.groupOrigin == "builtin")
	}
	return on
}
