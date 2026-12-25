package main

import (
	"context"
	"maps"
	"net/netip"
	"net/url"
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
	Kind            string `json:"kind"` // domain or address
	Target          string `json:"target"`
	Client          string `json:"client,omitempty"`
	Time            int64  `json:"time"`
	Qtype           string `json:"qtype"`
	Transport       string `json:"transport"`
	Listener        string `json:"listener,omitempty"`
	ResolveUpstream bool   `json:"resolveUpstream"`
}

// simulatedAddress is what the lists say of an address, and what comes of it for a connection to it.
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
			Time            *int64 `json:"time"`
			Qtype           string `json:"qtype"`
			Transport       string `json:"transport"`
			Listener        string `json:"listener"`
			ResolveUpstream bool   `json:"resolveUpstream"`
		}{Qtype: "A", Transport: "UDP", ResolveUpstream: true}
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
		out := simulation{Input: simulatedInput{Kind: "domain", Target: name, Time: at.Unix(), Qtype: dnswire.TypeStr(qtype), Transport: p.Transport, ResolveUpstream: p.ResolveUpstream}}
		if client.IsValid() {
			out.Input.Client = client.String()
		}
		if listener.IsValid() {
			out.Input.Listener = listener.String()
		}

		var trace *dns.Trace
		addrs, known := []netip.Addr{address}, true
		if address.IsValid() {
			out.Input.Kind, out.Input.Target = "address", address.String()
		} else {
			t, err := l.traced(ctx, traces, at, dns.TraceQuery{Name: name, Type: qtype, Client: client, Transport: p.Transport, Listener: listener, NoUpstream: !p.ResolveUpstream, Withheld: true})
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
		ip, judged := ipSegment(listed, known)
		if trace != nil && trace.Withheld != nil && len(addrs) > 0 {
			ip.Params = map[string]string{"withheld": "true"} // the client is not given these addresses
		}
		out.Segments = append(out.Segments, ip, dns.Segment{ID: segmentFirewall, Status: dns.Unknown, Code: "platform"})
		ingest, err := l.settings.GetClear("ingest")
		suppression, _ := ingest["suppression"].(bool)
		out.Diagnosis, out.Solutions = diagnose(trace, out.Input, ip, judged, err == nil && suppression)
		return out, nil
	}}
}

// simulatedTarget is the domain or the address that s, a URL, a domain or an address, leads to.
func simulatedTarget(s string) (name string, address netip.Addr, err error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return "", a.Unmap(), nil
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err == nil {
		if a, notAddress := netip.ParseAddr(u.Hostname()); notAddress == nil && a.Zone() == "" && (u.Path == "" || u.Scheme != "") {
			return "", a.Unmap(), nil
		} else if notAddress != nil {
			if name, err = plainDomain("target", u.Hostname()); err == nil {
				return name, address, nil
			}
		}
	}
	return "", address, newError(codeInvalidArgument, "no target", fieldError{Field: "target", Message: "must be a URL, a domain name, or an IPv4 or IPv6 address"})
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

// targetsOf is the addresses that the client connects to, or would if DNSBL did not block the name, and whether Core knows them.
func targetsOf(t dns.Trace) (addrs []netip.Addr, known bool) {
	if t.Withheld != nil {
		return t.Withheld.Addresses, t.Withheld.Known
	}
	last, a := answered(t)
	return a.Addresses, len(a.Addresses) > 0 || last.Status != dns.Unknown
}

// ipSegment is what the sets do with a connection that goes out to each of listed. known is whether these are the target's addresses.
func ipSegment(listed []listedAddress, known bool) (dns.Segment, []simulatedAddress) {
	s := dns.Segment{ID: segmentIPLists}
	if len(listed) == 0 {
		if s.Status, s.Code = dns.Skipped, "no_address"; !known {
			s.Status, s.Code = dns.Unknown, "not_resolved"
		}
		return s, nil
	}
	judged := make([]simulatedAddress, len(listed))
	for i, a := range listed {
		status, code := judge(a)
		judged[i] = simulatedAddress{a, status, code}
	}
	s.Details = judged
	has := func(status dns.StepStatus) int {
		return slices.IndexFunc(judged, func(a simulatedAddress) bool { return a.Status == status })
	}
	i := 0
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

// blocks is whether pfBlockerNG's own rules for s block a connection to an address that it holds. CrowdSec's do so in both directions.
func blocks(s listedSet) bool {
	return s.Class == crowdSecClass || s.Action == "deny" && slices.Contains(s.Direction, "egress")
}

// judge is what the sets that say something of a do with a connection to it.
func judge(a listedAddress) (dns.StepStatus, string) {
	var held, blocked, permitted, others bool
	unknown := slices.Contains(a.Unknown, "sets")
	for _, s := range a.Sets {
		switch {
		case s.State == update.SetUnknown:
			unknown = true
		case s.State != update.SetHeld:
			held = true
		case blocks(s):
			blocked = true
		case s.Action == "permit" && slices.Contains(s.Direction, "egress"):
			permitted = true
		case s.Action == "alias_only":
			others = true
		default:
			held = true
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
	case held || permitted:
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
		for _, s := range ipSolutions(judged, suppression) {
			if dnsBlocks {
				s.Guardrails = append(s.Guardrails, guardrail{Code: "dns_block_stays"})
			}
			solutions = append(solutions, s)
		}
	case ip.Status == dns.Unknown:
		code := ip.Code
		if code == "not_resolved" {
			code = "unknown"
		}
		found = append(found, finding{Layer: "ip", Code: code})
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
		return f, change("allow_client", map[string]string{"client": in.Client})
	case last.Status != dns.Blocked && t.Withheld == nil:
		if f.Code == "nxdomain" || f.Code == "nodata" {
			f.Code, f.Params = "no_record", map[string]string{"rcode": a.Rcode}
			return f, nil
		}
		return finding{}, nil
	}

	f.Code, f.Params = "blocked", map[string]string{"policy": a.Policy, "rule": a.Rule}
	by, name := decidedBy(t)
	if name != t.Name {
		f.Code, f.Params["name"] = "cname_blocked", name
	}
	var s *solution
	switch {
	case a.Action == "noaaaa":
		f.Code = "no_aaaa"
		s = change("turn_off", map[string]string{"policy": a.Policy, "feature": "noAaaa"})
	case a.Action == "safesearch": // the one list of SafeSearch that says a name does not exist
		s = change("turn_off", map[string]string{"policy": a.Policy, "feature": "safeSearchDoh"})
	case by.Temporary == "lock":
		return f, change("end_lock", map[string]string{"domain": name})
	case by.Match != nil && by.Match.Group == "DNSBL_Policy": // the settings refuse a Permit beside the same Deny
		s = change("remove_deny", map[string]string{"policy": a.Policy, "entry": by.Match.Entry})
	default: // allowing the name asked covers its CNAME targets
		s = change("allow_domain", map[string]string{"policy": a.Policy, "domain": t.Name})
	}
	s.Guardrails = append(s.Guardrails, policyGuardrails(t, a.Policy)...)
	return f, s
}

// decidedBy is what the list that blocks says, and the name it says it of: t's own, or a CNAME target.
func decidedBy(t dns.Trace) (decider.NameTrace, string) {
	for _, s := range t.Segments {
		switch d := s.Details.(type) {
		case []decider.LayerTrace:
			if n := len(d); s.Status == dns.Blocked && n > 0 {
				return d[n-1].NameTrace, t.Name
			}
		case []decider.AliasTrace:
			if i := slices.IndexFunc(d, func(a decider.AliasTrace) bool { return a.Blocked }); s.Status == dns.Blocked && i >= 0 {
				return d[i].NameTrace, d[i].Name
			}
		}
	}
	return decider.NameTrace{}, t.Name
}

// policyGuardrails is where a change has no effect for t's client: a policy that does not apply to it, and one that comes after policy.
func policyGuardrails(t dns.Trace, policy string) (out []guardrail) {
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
		if i := slices.Index(who.Policies, policy); i >= 0 && i+1 < len(who.Policies) {
			out = append(out, guardrail{"later_permit_no_effect", who.Policies[i+1:]})
		}
	}
	return out
}

// ipSolutions is what to change for each blocked address, once each.
func ipSolutions(judged []simulatedAddress, suppression bool) (out []solution) {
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
			if s.State != update.SetHeld || !blocks(s) {
				continue
			}
			if s.Class == crowdSecClass {
				add("end_crowdsec_decision", map[string]string{"address": a.Address, "table": s.Table, "entry": s.Entry})
				continue
			}
			permit, suppress := len(s.Feeds) == 0 && s.Reputation == nil, s.Reputation != nil
			for _, f := range s.Feeds {
				switch f.Kind {
				case update.KindCustom:
					add("remove_custom_entry", map[string]string{"address": a.Address, "table": s.Table, "feed": f.Feed, "entry": f.Entry})
				case update.KindGeoIP: // Suppression does not open a continent's set
					permit = true
				default:
					suppress = true
				}
			}
			switch {
			case permit || suppress && !(suppression && s.Class == "deny"):
				add("permit_address", map[string]string{"address": a.Address}, guardrail{Code: "rule_order"})
			case suppress:
				add("suppress_address", map[string]string{"address": a.Address})
			}
		}
	}
	return out
}
