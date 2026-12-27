package main

import (
	"context"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// maxTraces is how many simulations ask pfB-DNS at once; the others wait.
const maxTraces = 4

// The segments that follow those of the DNS trace.
const (
	segmentIPLists  = "ip_lists" // []simulatedAddress
	segmentFirewall = "firewall" // the platform's to fill (#5138): Core evaluates no rule
)

// simulatedInput is the traffic as Core understood it.
type simulatedInput struct {
	Kind            string     `json:"kind"` // domain or address
	Target          string     `json:"target"`
	Client          netip.Addr `json:"client,omitzero"`
	Direction       string     `json:"direction"` // egress, or ingress for a connection that comes in from Client
	Time            int64      `json:"time"`
	Qtype           string     `json:"qtype,omitempty"`
	Transport       string     `json:"transport,omitempty"`
	Listener        netip.Addr `json:"listener,omitzero"`
	ResolveUpstream *bool      `json:"resolveUpstream,omitempty"`
}

// simulatedAddress is what the lists say of an address, and what comes of it for a connection to it, or from it.
type simulatedAddress struct {
	listedAddress
	Status dns.StepStatus `json:"status"`
	Code   string         `json:"code"`
}

// finding is one reason why the target is not reached. Layer is dns, ip, or "" for none that Core knows of.
type finding struct {
	Layer  string            `json:"layer"`
	Code   string            `json:"code"`
	Params map[string]string `json:"params,omitempty"`
}

// solution is one change, and what it does not do.
type solution struct {
	finding
	Guardrails []guardrail `json:"guardrails"`
}

type guardrail struct {
	Code     string   `json:"code"`
	Policies []string `json:"policies,omitempty"`
}

type simulation struct {
	Input     simulatedInput `json:"input"`
	Segments  []dns.Segment  `json:"segments"`
	Diagnosis []finding      `json:"diagnosis"`
	Solutions []solution     `json:"solutions"`
}

// simulator is SimulateTraffic (#4300): why a client does not reach a target, as far as Core decides it. It changes nothing.
func (l *lister) simulator() method {
	traces := make(chan struct{}, maxTraces)
	return method{call: func(ctx context.Context, params []byte) (any, error) {
		p := struct {
			Target          string `json:"target"`
			Client          string `json:"client"`
			Direction       string `json:"direction"`
			Time            *int64 `json:"time"`
			Qtype           string `json:"qtype"`
			Transport       string `json:"transport"`
			Listener        string `json:"listener"`
			ResolveUpstream bool   `json:"resolveUpstream"`
		}{Direction: "egress", Qtype: "A", Transport: "UDP", ResolveUpstream: true}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		name, address, err := simulatedTarget(p.Target)
		if err != nil {
			return nil, err
		}
		client, err := optionalAddress("client", p.Client)
		if err != nil {
			return nil, err
		}
		listener, err := optionalAddress("listener", p.Listener)
		if err != nil {
			return nil, err
		}
		at, err := l.at(p.Time)
		if err != nil {
			return nil, err
		}
		qtype := dnswire.TypeOf(p.Qtype)
		if qtype == 0 {
			return nil, newError(codeInvalidArgument, "not a type", fieldError{Field: "qtype", Message: "must be a DNS record type, such as A or AAAA"})
		}
		if !dns.IsTransport(p.Transport) {
			return nil, newError(codeInvalidArgument, "not a transport", fieldError{Field: "transport", Message: "must be UDP, TCP, DoT, DoH or DoQ"})
		}
		incoming := p.Direction == "ingress"
		switch {
		case !incoming && p.Direction != "egress":
			return nil, newError(codeInvalidArgument, "not a direction", fieldError{Field: "direction", Message: "must be egress or ingress"})
		case incoming && !address.IsValid(): // the client asks its own DNS for the name, not pfB-DNS
			return nil, newError(codeInvalidArgument, "no address", fieldError{Field: "target", Message: "must be an IPv4 or IPv6 address when the connection comes in"})
		case incoming && !client.IsValid():
			return nil, newError(codeInvalidArgument, "no client", fieldError{Field: "client", Message: "must be the address that the connection comes in from"})
		case incoming && client.Is4() != address.Is4():
			return nil, newError(codeInvalidArgument, "not one IP version", fieldError{Field: "client", Message: "must be of the same IP version as the target"})
		}
		resolveUpstream := p.ResolveUpstream
		out := simulation{Input: simulatedInput{Kind: "domain", Target: name, Client: client, Direction: p.Direction, Time: at.Unix(), Qtype: dnswire.TypeStr(qtype),
			Transport: p.Transport, Listener: listener, ResolveUpstream: &resolveUpstream}}

		var trace *dns.Trace
		addrs, known := []netip.Addr{address}, true
		if address.IsValid() {
			out.Input.Kind, out.Input.Target = "address", address.String()
			out.Input.Qtype, out.Input.Transport, out.Input.ResolveUpstream = "", "", nil
			if incoming { // the rules for what comes in match its source
				addrs[0] = client
			}
		} else {
			t, err := l.traced(ctx, traces, at, dns.TraceQuery{Name: name, Type: qtype, Client: client, Transport: p.Transport, Listener: listener, NoUpstream: !p.ResolveUpstream})
			if err != nil {
				return nil, err
			}
			trace, out.Segments = &t, t.Segments
			addrs, known = targetsOf(t)
		}
		done, err := take(ctx, l.turn)
		if err != nil {
			return nil, err
		}
		defer done()
		listed, err := l.addresses(ctx, addrs)
		if err != nil {
			return nil, err
		}
		ip, judged := ipSegment(listed, known, p.Direction)
		out.Segments = append(out.Segments, ip, dns.Segment{ID: segmentFirewall, Status: dns.Unknown, Code: "platform"})
		ingest, _ := l.settings.GetClear("ingest") // nil, and so off, before there are settings
		suppression, _ := ingest["suppression"].(bool)
		out.Diagnosis, out.Solutions = diagnose(trace, out.Input, ip, judged, suppression)
		return out, nil
	}}
}

var prefixLength = regexp.MustCompile(`^/[0-9]{1,3}$`)

// simulatedTarget is the domain or the address that s, a URL (its scheme can be left out), a domain or an address, leads to.
func simulatedTarget(s string) (name string, address netip.Addr, err error) {
	refused := newError(codeInvalidArgument, "no target", fieldError{Field: "target", Message: "must be a URL, a domain name, or an IPv4 or IPv6 address"})
	host, path, isURL := s, "", false
	if scheme, rest, found := strings.Cut(s, "://"); found && !strings.ContainsAny(scheme, `/?#\`) {
		host, isURL = rest, true
	}
	if i := strings.IndexAny(host, `/?#\`); i >= 0 { // a browser reads a backslash as a slash
		host, path = host[:i], host[i:]
	}
	if _, err := netip.ParseAddr(host); err == nil && !isURL && prefixLength.MatchString(path) {
		return "", address, refused // a network, and no address with a path
	}
	host = host[strings.LastIndex(host, "@")+1:]
	if a, err := plainAddress("target", host); err == nil {
		return "", a, nil
	}
	port := ""
	if inside, after, found := strings.Cut(host, "]"); found && strings.HasPrefix(inside, "[") {
		if address, err = plainAddress("target", inside[1:]); err != nil || after != "" && after[0] != ':' {
			return "", netip.Addr{}, refused
		}
		host, port = "", strings.TrimPrefix(after, ":")
	} else {
		var colon bool
		if host, port, colon = strings.Cut(host, ":"); colon && port == "" && !isURL { // "http:/a.example"
			return "", netip.Addr{}, refused
		}
	}
	if strings.Trim(port, "0123456789") != "" {
		return "", netip.Addr{}, refused
	}
	if address.IsValid() {
		return "", address, nil
	}
	bare := strings.TrimSuffix(host, ".")
	if a, err := plainAddress("target", bare); err == nil {
		return "", a, nil
	}
	name, err = plainDomain("target", host)
	last := name[strings.LastIndex(name, ".")+1:]
	if err != nil || strings.ContainsAny(name, `<>[]%\/?#@:`) || strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") { // no domain ends in a number: an address mistyped
		return "", address, refused
	}
	return name, address, nil
}

// traced is q's trace, when it is its turn.
func (l *lister) traced(ctx context.Context, turn chan struct{}, at time.Time, q dns.TraceQuery) (dns.Trace, error) {
	if l.dns == nil {
		return dns.Trace{Name: q.Name, Segments: []dns.Segment{{ID: dns.SegmentAccess, Status: dns.Unknown, Code: "not_serving"},
			{ID: dns.SegmentAnswer, Status: dns.Unknown, Code: "unknown", Params: map[string]string{"because": dns.SegmentAccess}, Details: dns.Answer{}}}}, nil
	}
	done, err := take(ctx, turn)
	if err != nil {
		return dns.Trace{}, err
	}
	defer done()
	return l.dns.trace(ctx, q, at)
}

// answered is the last step of t, and what the client gets.
func answered(t dns.Trace) (dns.Segment, dns.Answer) {
	last := t.Segments[len(t.Segments)-1]
	a, _ := last.Details.(dns.Answer)
	return last, a
}

// targetsOf is the addresses that the client connects to, or would if DNSBL did not hide them, and whether Core knows them.
func targetsOf(t dns.Trace) (addrs []netip.Addr, known bool) {
	if t.Withheld != nil {
		return t.Withheld.Addresses, t.Withheld.Known
	}
	last, a := answered(t)
	return a.Addresses, len(a.Addresses) > 0 || last.Status == dns.Pass
}

// ipSegment is what the sets do with a connection to each of listed, or from it, as direction says. known is whether these are the addresses to look at.
func ipSegment(listed []listedAddress, known bool, direction string) (dns.Segment, []simulatedAddress) {
	s := dns.Segment{ID: segmentIPLists}
	if len(listed) == 0 {
		if s.Status, s.Code = dns.Skipped, "no_address"; !known {
			s.Status, s.Code = dns.Unknown, "not_resolved"
		}
		return s, nil
	}
	judged := make([]simulatedAddress, len(listed))
	for i, a := range listed {
		a.Sets = slices.Clone(a.Sets)
		for j := range a.Sets {
			a.Sets[j].Effect = setEffect(a.Sets[j], direction)
		}
		status, code := judge(a, direction)
		judged[i] = simulatedAddress{a, status, code}
	}
	s.Details = judged
	has := func(status dns.StepStatus) int {
		return slices.IndexFunc(judged, func(a simulatedAddress) bool { return a.Status == status })
	}
	var i int
	switch blocked, unknown := has(dns.Blocked), has(dns.Unknown); {
	case blocked >= 0 && slices.ContainsFunc(judged, func(a simulatedAddress) bool { return a.Status != dns.Blocked }):
		s.Status, s.Code = dns.Alert, "some_blocked"
		return s, judged
	case unknown >= 0:
		i = unknown
	default:
		i = max(0, slices.IndexFunc(judged, func(a simulatedAddress) bool { return a.Code == "listed" }))
	}
	s.Status, s.Code = judged[i].Status, judged[i].Code
	return s, judged
}

// blocks is whether pfBlockerNG's own rules for s block a connection of this direction with an address that it holds. CrowdSec's do so in both.
func blocks(s listedSet, direction string) bool {
	return s.Class == crowdSecClass || s.Action == "deny" && slices.Contains(s.Direction, direction)
}

// setEffect is how s bears on a connection of direction.
func setEffect(s listedSet, direction string) string {
	switch {
	case s.State == update.SetUnknown:
		return "unknown"
	case s.State != update.SetHeld:
		return "inactive"
	case blocks(s, direction):
		return "blocks"
	case s.Action == "permit" && slices.Contains(s.Direction, direction):
		return "permits"
	case s.Action == "match" && slices.Contains(s.Direction, direction):
		return "matches"
	case s.Action == "alias_only":
		return "alias_only"
	case s.Action == "":
		return "unknown"
	default:
		return "other_direction"
	}
}

// judge is what the sets that say something of a do with a connection of this direction.
func judge(a listedAddress, direction string) (dns.StepStatus, string) {
	var blocked, permitted, others bool
	unknown := slices.Contains(a.Unknown, "sets")
	for _, s := range a.Sets {
		permits := s.Action == "permit" && slices.Contains(s.Direction, direction)
		switch {
		case s.State == update.SetUnknown:
			unknown = unknown || blocks(s, direction) || permits || s.Action == "alias_only" || s.Action == ""
			permitted = permitted || permits // it may be
		case s.State != update.SetHeld: // an unlock or Suppression keeps it out
		case blocks(s, direction):
			blocked = true
		case permits:
			permitted = true
		case s.Action == "alias_only":
			others = true
		}
	}
	switch {
	case blocked && permitted: // the order of the rules says which
		return dns.Unknown, "firewall_decides"
	case blocked:
		return dns.Blocked, "blocked"
	case unknown:
		return dns.Unknown, "unknown"
	case others: // which the administrator's own rules may use
		return dns.Unknown, "firewall_decides"
	case len(a.Sets) > 0:
		return dns.Pass, "listed"
	}
	return dns.Pass, "no_match"
}

// diagnose is why the target is not reached, by layer, and what to change. trace is nil for a target that is an address.
func diagnose(trace *dns.Trace, in simulatedInput, ip dns.Segment, judged []simulatedAddress, suppression bool) (found []finding, solutions []solution) {
	solutions = []solution{}
	ipBlocks := ip.Status == dns.Blocked || ip.Status == dns.Alert
	dnsBlocks := false
	if trace != nil {
		f, change := diagnoseDNS(*trace, in)
		if f.Code != "" {
			found = append(found, f)
		}
		if w := trace.Withheld; w != nil && w.Known && len(w.Addresses) == 0 && (in.Qtype == "A" || in.Qtype == "AAAA") { // no change brings an address
			change = nil
			found = append(found, finding{Layer: "dns", Code: "no_record"})
		}
		if dnsBlocks = change != nil; dnsBlocks {
			if ipBlocks {
				change.Guardrails = append(change.Guardrails, guardrail{Code: "ip_block_stays"})
			}
			solutions = append(solutions, *change)
		}
	}
	switch {
	case ipBlocks:
		found = append(found, finding{Layer: "ip", Code: ip.Code})
		for _, s := range ipSolutions(judged, suppression, in.Direction) {
			if dnsBlocks {
				s.Guardrails = append(s.Guardrails, guardrail{Code: "dns_block_stays"})
			}
			solutions = append(solutions, s)
		}
		if i := slices.IndexFunc(judged, func(a simulatedAddress) bool { return a.Status == dns.Unknown }); i >= 0 {
			found = append(found, finding{Layer: "ip", Code: judged[i].Code}) // beside those that are blocked
		}
	case ip.Status == dns.Unknown:
		found = append(found, finding{Layer: "ip", Code: ip.Code})
	}
	if len(found) == 0 {
		found = []finding{{Code: "none"}}
	}
	return found, solutions
}

// diagnoseDNS is why t ends without the target's addresses, and what to change; a finding without a code when it does not.
func diagnoseDNS(t dns.Trace, in simulatedInput) (finding, *solution) {
	last, a := answered(t)
	f := finding{Layer: "dns", Code: last.Code}
	change := func(code string, params map[string]string) *solution {
		return &solution{finding{"dns", code, params}, []guardrail{}}
	}
	switch {
	case last.Status == dns.Unknown:
		f.Params = last.Params
		return f, nil
	case last.Status == dns.Failed:
		f.Code, f.Params = "resolution_failed", map[string]string{"rcode": a.Rcode}
		return f, nil
	case last.Status == dns.Blocked && a.Action == "": // the Resolver ACL
		return f, change("allow_client", map[string]string{"client": in.Client.String()})
	case t.Withheld == nil:
		if f.Code == "nxdomain" || f.Code == "nodata" {
			f.Code, f.Params = "no_record", map[string]string{"rcode": a.Rcode}
			return f, nil
		}
		return finding{}, nil
	}

	f.Code, f.Params = "blocked", map[string]string{"policy": a.Policy, "rule": a.Rule}
	by, name, lock := decidedBy(t, a)
	turnOff := func(feature string) *solution {
		return change("turn_off", map[string]string{"policy": a.Policy, "feature": feature})
	}
	if name != t.Name {
		f.Code, f.Params["name"] = "cname_blocked", name
	}
	domain := t.Name
	if !strings.Contains(domain, ".") { // the settings take a single label with a leading dot alone
		domain = "." + domain
	}
	var s *solution
	switch {
	case a.Action == "noaaaa":
		f.Code = "no_aaaa"
		s = turnOff("noAaaa")
	case a.Action == "safesearch":
		f.Code = "safesearch"
		s = turnOff(by.Feature)
	case lock != "":
		return f, change("end_lock", map[string]string{"domain": lock})
	case by.Match != nil && by.Match.Group == decider.PolicyDeny && by.Match.Entry == domain: // the settings refuse a Permit beside the same Deny
		s = change("remove_deny", map[string]string{"policy": a.Policy, "entry": by.Match.Entry})
	default: // allowing the name asked covers its CNAME targets
		if s = change("allow_domain", map[string]string{"policy": a.Policy, "domain": domain}); by.Lock != "" {
			s.Guardrails = append(s.Guardrails, guardrail{Code: "lock_stays"})
		}
	}
	s.Guardrails = append(s.Guardrails, policyGuardrails(t, a.Policy, a.Action != "block" || by.Strength == decider.StrengthUser)...)
	return f, s
}

// decidedBy is the layer that hides the addresses by answer a, with what it says of a name, and that name: t's own, or a CNAME target. lock
// is the domain whose temporary lock takes away what would allow the name, there or in another layer; "" for none.
func decidedBy(t dns.Trace, a dns.Answer) (by decider.LayerTrace, name, lock string) {
	var layers []decider.LayerTrace // of t's own name
	var target []decider.AliasTrace // the layers that judged the target it is by, the last one judged
	var order []string              // the client's policies and Baseline
	for _, s := range t.Segments {
		switch d := s.Details.(type) {
		case dns.TracedClient:
			order = d.Policies
		case []decider.LayerTrace:
			layers = d
		case []decider.AliasTrace:
			if s.Status == dns.Blocked && len(d) > 0 {
				target = slices.DeleteFunc(slices.Clone(d), func(o decider.AliasTrace) bool { return o.Name != d[len(d)-1].Name })
			}
		}
	}
	wins := func(policy string, strength int) bool { // over the block: it is stronger, or as strong and no later
		return strength > by.Strength || strength == by.Strength && slices.Index(order, policy) <= slices.Index(order, a.Policy)
	}
	note := func(policy string, n decider.NameTrace) { // what the lock took away decides once it ends
		if lock == "" && n.Temporary == "lock" && wins(policy, n.Strength) {
			lock = n.Lock
		}
	}
	if i := slices.IndexFunc(target, func(o decider.AliasTrace) bool { return o.Blocked && o.Policy == a.Policy }); i >= 0 {
		by, name = decider.LayerTrace{NameTrace: target[i].NameTrace}, target[i].Name
		for _, o := range target {
			note(o.Policy, o.NameTrace)
		}
		for _, l := range layers {
			if l.Policy != a.Policy { // what allows t's own name there need not cover its targets: the target's lock above says
				note(l.Policy, l.NameTrace)
				if lock == "" && l.Permit != "" && wins(l.Policy, l.Strength) {
					lock = by.Lock // it takes away what l's permit of t's own name covers
				}
			}
		}
		return by, name, lock
	}
	if i := slices.IndexFunc(layers, func(l decider.LayerTrace) bool { return l.Action != "" }); i >= 0 {
		by = layers[i]
	}
	for _, l := range layers {
		note(l.Policy, l.NameTrace)
	}
	return by, t.Name, lock
}

// policyGuardrails is where a change has no effect for t's client: a policy that does not apply to it, and, where
// policy is final, one that comes after it: only what the user blocks, and what hides the addresses otherwise, stands against a later Permit.
func policyGuardrails(t dns.Trace, policy string, final bool) (out []guardrail) {
	for _, s := range t.Segments {
		who, ok := s.Details.(dns.TracedClient)
		if !ok {
			continue
		}
		if len(who.Skipped) > 0 {
			g := guardrail{Code: "other_policies_no_effect"}
			for _, p := range who.Skipped {
				g.Policies = append(g.Policies, p.Policy)
			}
			out = append(out, g)
		}
		if i := slices.Index(who.Policies, policy); final && i >= 0 && i+1 < len(who.Policies) {
			out = append(out, guardrail{"later_permit_no_effect", who.Policies[i+1:]})
		}
	}
	return out
}

// ipSolutions is what to change for each blocked address, once each.
func ipSolutions(judged []simulatedAddress, suppression bool, direction string) (out []solution) {
	add := func(code string, params map[string]string, rails ...guardrail) {
		s := solution{finding{"ip", code, params}, append([]guardrail{}, rails...)}
		if !slices.ContainsFunc(out, func(o solution) bool { return o.Code == code && maps.Equal(o.Params, params) }) {
			out = append(out, s)
		}
	}
	for _, a := range judged {
		if a.Status != dns.Blocked {
			continue
		}
		for _, s := range a.Sets {
			if s.State != update.SetHeld || !blocks(s, direction) {
				continue
			}
			if s.Class == crowdSecClass {
				add("end_crowdsec_decision", map[string]string{"address": a.Address, "table": s.Table, "entry": s.Entry})
				continue
			}
			if len(s.Feeds) == 0 || slices.Contains(a.Unknown, "feeds") {
				continue // the change depends on the lists. In none: they are newer than the set, and dropped it
			}
			permit, suppress := false, false
			for _, f := range s.Feeds {
				switch f.Kind {
				case update.KindCustom:
					if f.made { // nobody typed the /24, or what Suppression left of it, and it opens those
						if suppress = true; f.own == "" {
							continue
						}
						f.Entry = f.own
					}
					add("remove_custom_entry", map[string]string{"address": a.Address, "table": s.Table, "feed": f.Feed, "entry": f.Entry})
				case update.KindGeoIP: // a country's networks: Suppression opens those of a group's own row, and none of a continent's set
					permit = true
				default:
					suppress = true
				}
			}
			switch {
			case permit || suppress && !(suppression && s.Class == "deny"): // an inverted Deny rule has a native set, which is not suppressed
				add("permit_address", map[string]string{"address": a.Address}, guardrail{Code: "rule_order"})
			case suppress:
				add("suppress_address", map[string]string{"address": a.Address})
			}
		}
	}
	return out
}
