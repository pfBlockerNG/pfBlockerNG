package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// A trace is what pfB-DNS answers to one hypothetical query, and why (issue #4299): docs/misc/dns-trace.md lists the segments and their codes.

// TraceQuery is the query traced.
type TraceQuery struct {
	Name       string     // as DNS writes it (an IDN in its xn-- form); a trailing dot does not matter
	Type       uint16     // 0 is A
	Client     netip.Addr // invalid: none, which gets Baseline alone
	Transport  string     // one of transportNames; "" is UDP
	Listener   netip.Addr // the address asked; invalid: not known
	NoUpstream bool       // ask neither Unbound nor a server
	// IgnoreTemporary asks for the answer without the temporary unlocks and locks and without DNSBL Control's commands, such as a bypass
	IgnoreTemporary bool
	// Clients is who the client is, by text, the Group Policies of the snapshot served
	Clients func(text []byte, client netip.Addr) clientpolicy.Explanation
}

// Trace is the answer's way through pfB-DNS: a Segment for each step reached, in order, the last of which is the answer.
type Trace struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Segments []Segment `json:"segments"`
	Withheld *Withheld `json:"-"` // nil: DNSBL hides no address
}

// Withheld is the addresses that a client would get for a name if DNSBL did not hide them: by a block, No AAAA, or a SafeSearch row that has none.
// Known is false when they were not asked, or did not come. One query upstream asks them, which the client's would not.
type Withheld struct {
	Known     bool
	Addresses []netip.Addr
}

// Segment is one step. Code, with Params, says what happened; Details is of the type that the segment's constant names.
type Segment struct {
	ID      string            `json:"id"`
	Status  StepStatus        `json:"status"`
	Code    string            `json:"code"`
	Params  map[string]string `json:"params,omitempty"`
	Details any               `json:"details,omitempty"`
}

// StepStatus is how a step ended.
type StepStatus string

const (
	Pass    StepStatus = "pass"
	Alert   StepStatus = "alert"
	Blocked StepStatus = "blocked"
	Skipped StepStatus = "skipped"
	Unknown StepStatus = "unknown" // Core cannot say what the step would do: never taken for a Pass
	Failed  StepStatus = "error"
)

// The segments, in order.
const (
	SegmentAccess     = "access"
	SegmentOwnAnswer  = "own_answer"
	SegmentClients    = "clients"    // TracedClient
	SegmentLayers     = "layers"     // []decider.LayerTrace
	SegmentResolution = "resolution" // Resolution
	SegmentCNAME      = "cname"      // []decider.AliasTrace
	SegmentAnswer     = "answer"     // Answer
)

// TracedClient is who the client is, which policies apply to it and why the others do not, and what bypasses them all.
type TracedClient struct {
	clientpolicy.Explanation
	Bypass      string `json:"bypass,omitempty"` // decider.BypassList or decider.BypassControl
	BlockingOff bool   `json:"blockingOff,omitempty"`
}

// Resolution is what was asked for the answer: the name, or the name that SafeSearch redirects to.
type Resolution struct {
	Exchanges []Exchange `json:"exchanges"`
	Chain     []string   `json:"chain,omitempty"` // the CNAME targets, in order
}

// Exchange is one query asked, where it went and what came back.
type Exchange struct {
	Name string `json:"name"`
	forward.Hop
	DurationMs int64    `json:"durationMs"`
	Rcode      string   `json:"rcode,omitempty"`
	Records    []Record `json:"records,omitempty"`
}

// Record is one record of an answer; Data is an address or a CNAME target, "" for another type.
type Record struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	TTL  uint32 `json:"ttl,omitempty"`
}

// Answer is what the client gets, and which policy decided it.
type Answer struct {
	Rcode      string       `json:"rcode,omitempty"` // "" is no reply
	Records    []Record     `json:"records,omitempty"`
	Addresses  []netip.Addr `json:"addresses,omitempty"`
	Policy     string       `json:"policy,omitempty"` // "": none decided
	Action     string       `json:"action,omitempty"` // decider.Decided's
	Rule       string       `json:"rule,omitempty"`
	Generation int64        `json:"generation,omitempty"` // of the DNSBL snapshot
}

// IsTransport is whether a client can ask over name.
func IsTransport(name string) bool { return slices.Contains(transportNames[:], name) }

const maxChain = 16 // CNAMEs followed in one reply; Unbound gives up at fewer

// tracer collects a trace.
type tracer struct {
	Trace
	q       TraceQuery
	qtype   dnsmessage.Type
	wire    []byte
	unknown []string // the segments whose outcome is not known
}

func (t *tracer) add(id string, status StepStatus, code string, params map[string]string, details any) {
	if status == Unknown {
		t.unknown = append(t.unknown, id)
	}
	t.Segments = append(t.Segments, Segment{id, status, code, params, details})
}

// answer ends the trace; what rests on something unknown is unknown, with what is known of it as its details.
func (t *tracer) answer(status StepStatus, code string, params map[string]string, a Answer) Trace {
	if len(t.unknown) > 0 {
		status, code, params = Unknown, "unknown", map[string]string{"because": strings.Join(t.unknown, ",")}
	}
	t.add(SegmentAnswer, status, code, params, a)
	return t.Trace
}

// Trace is what a query like q would be answered now, and why, by what answers clients: the ACL, pfB-DNS's own answers, the decider with
// its snapshot, settings and unlocks, and the forwarder. It leaves no log row, counter, IDN alert, pinhole or cached decision or reply
// behind. The queries it sends upstream are real, and Unbound may cache their answers. The error is a q that is no query, or a trace that failed.
func (g *Gateway) Trace(ctx context.Context, q TraceQuery) (trace Trace, err error) {
	t := &tracer{q: q, qtype: dnsmessage.Type(cmp.Or(q.Type, uint16(dnsmessage.TypeA)))}
	if err := t.build(); err != nil {
		return Trace{}, err
	}
	g.mu.Lock()
	srv, state := g.srv, g.outcome.State
	g.mu.Unlock()
	if srv == nil || !srv.g.enter() {
		t.add(SegmentAccess, Unknown, "not_serving", map[string]string{"state": state}, nil)
		return t.answer("", "", nil, Answer{}), nil
	}
	defer srv.g.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			trace, err = Trace{}, fmt.Errorf("the trace failed: %v", r)
		}
	}()
	return t.run(ctx, srv)
}

// build makes the query's wire.
func (t *tracer) build() error {
	if t.q.Transport != "" && !IsTransport(t.q.Transport) {
		return fmt.Errorf("%.64q is no transport", t.q.Transport)
	}
	t.Name = plainName(t.q.Name)
	name, err := dnsmessage.NewName(t.Name + ".")
	if err != nil || (t.Name == "" && t.q.Name != ".") || strings.ContainsFunc(t.Name, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("%.64q is no DNS name", t.q.Name)
	}
	t.Type = dnswire.TypeStr(uint16(t.qtype))
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: t.qtype, Class: dnsmessage.ClassINET}}}
	if t.wire, err = msg.Pack(); err != nil {
		return fmt.Errorf("%.64q is no DNS name: %w", t.q.Name, err)
	}
	return nil
}

// errLate ends a trace that took as long as a client's query may.
var errLate = errors.New("the time of a query is over")

func (t *tracer) run(ctx context.Context, srv *server) (Trace, error) {
	g := srv.g
	ctx, cancel := context.WithTimeoutCause(ctx, 2*g.timeout+g.grace, errLate) // a client's query has as long
	defer cancel()
	defer context.AfterFunc(g.ctx, cancel)() // the gateway stops
	client, listener := t.q.Client.Unmap().WithZone(""), t.q.Listener.Unmap().WithZone("")

	plain := slices.Contains([]string{"", transportNames[clientUDP], transportNames[clientTCP]}, t.q.Transport)
	needsListener, judged := !listener.IsValid() && g.acl.listenerDecides(client, t.q.Transport == transportNames[clientDoH]), client
	if needsListener {
		judged = netip.Addr{} // go on as on an open one: without an address the ACL refuses nobody
	}
	disp, reply, by := g.judge(judged, listener, plain, false, t.wire)
	switch {
	case disp == hangUp:
		t.add(SegmentAccess, Blocked, "denied", nil, nil)
		return t.answer(Blocked, "no_reply", nil, Answer{}), nil
	case disp == replyNow && by == "":
		t.add(SegmentAccess, Blocked, "refused", nil, nil)
		return t.answer(Blocked, "refused", nil, answerOf(reply)), nil
	}
	switch {
	case needsListener:
		t.add(SegmentAccess, Unknown, "listener_needed", nil, nil)
	case client.IsValid():
		t.add(SegmentAccess, Pass, "allowed", nil, nil)
	default:
		t.add(SegmentAccess, Skipped, "no_client", nil, nil)
	}

	if by := t.listenerNeeded(g, listener, plain); by != "" {
		t.add(SegmentOwnAnswer, Unknown, "listener_needed", map[string]string{"by": by}, nil)
		return t.answer("", "", nil, Answer{}), nil
	}
	if disp == replyNow {
		t.add(SegmentOwnAnswer, Pass, "answered", map[string]string{"by": by}, nil)
		return t.replied(answerOf(reply)), nil
	}
	t.add(SegmentOwnAnswer, Pass, "none", nil, nil)

	var who *clientpolicy.Explanation
	explain := func(text []byte, addr netip.Addr) []string {
		e := t.q.Clients(text, addr)
		who = &e
		return e.Policies
	}
	asker, clientIP := netip.AddrFrom4([4]byte{127, 0, 0, 1}), ""
	if client.IsValid() {
		asker, clientIP = client, client.String()
	}
	if !listener.IsValid() {
		listener = netip.IPv4Unspecified()
	}
	src, dst := proxyEndpoints(netip.AddrPortFrom(asker, 53), netip.AddrPortFrom(listener, 53))
	router := g.router.Load().Tracer()
	defer router.Close()
	res := Resolution{}
	asked := false
	last, reads := Answer{}, false // of the last exchange, and whether its reply could be read
	exchange := func(ctx context.Context, w []byte) []byte {
		start := time.Now()
		reply, hop := router.Exchange(ctx, w, func(ctx context.Context, w []byte) []byte { return g.up.exchangeUDPThenTCP(ctx, src, dst, w) })
		elapsed := time.Since(start).Milliseconds()
		last = answerOf(reply)
		_, err := dnswire.Parse(reply)
		reads = err == nil
		res.Exchanges = append(res.Exchanges, Exchange{questionOf(w), hop, elapsed, last.Rcode, last.Records})
		return reply
	}
	var tr decider.Trace
	ended := false
	reply, late := g.decided(ctx, func(w []byte, _ string, fwd func([]byte) []byte, _, _, _ string) []byte {
		tr = srv.frontend.(*decider.Frontend).Trace(w, clientIP, fwd, explain, t.q.IgnoreTemporary)
		ended = true
		return tr.Reply
	}, client, listener, clientTCP, t.wire, func(ctx context.Context, w []byte) []byte {
		if asked = true; t.q.NoUpstream {
			return nil
		}
		return exchange(ctx, w)
	})
	if ctx.Err() != nil && context.Cause(ctx) != errLate {
		return Trace{}, fmt.Errorf("the trace was cut off: %w", ctx.Err())
	}
	if !ended {
		return Trace{}, errors.New("the trace failed: the decider panicked, which a client's query answers SERVFAIL")
	}
	if client.IsValid() && who == nil && !tr.NoModule && tr.Unbuilt == "" { // no policy has a layer, or the client is bypassed
		explain(tr.Clients, client)
	}

	t.clients(tr, who)
	t.layers(tr)
	chainEnd := t.resolution(&res, asked, late)
	t.aliases(tr, res, chainEnd)

	answer := Answer{}
	if !tr.Control && !(asked && t.q.NoUpstream) {
		answer = answerOf(reply)
	}
	answer.Generation = tr.Generation
	if d := tr.Decided; d.Action != "" {
		answer.Action, answer.Rule = d.Action, d.Rule
		if d.Action != "bypass" || tr.Bypass == "" {
			answer.Policy = policyID(d.Policy)
		}
	}
	safe := tr.Decided.Action == "safesearch" && len(answer.Addresses) == 0 && (answer.Rcode == "NOERROR" || answer.Rcode == "NXDOMAIN")
	if d := tr.Decided.Action; d == "block" || d == "noaaaa" || safe {
		hasAddress := t.qtype == dnsmessage.TypeA || t.qtype == dnsmessage.TypeAAAA || t.qtype == dnsmessage.TypeALL
		if (!asked || safe) && hasAddress && !t.q.NoUpstream { // of safe the name redirected to was asked, not the name itself
			exchange(ctx, t.wire) // t.resolution has written what the answer took
		}
		if t.Withheld = (&Withheld{Known: !hasAddress || resolved(res) && reads && (t.qtype != dnsmessage.TypeALL || len(last.Addresses) > 0)}); hasAddress && t.Withheld.Known {
			t.Withheld.Addresses = last.Addresses
		}
	}
	return t.replied(answer), nil
}

// listenerNeeded is which of pfB-DNS's own answers depends on the address asked, which is not known; "" when none does.
func (t *tracer) listenerNeeded(g *gateway, listener netip.Addr, plain bool) string {
	if listener.IsValid() {
		return ""
	}
	if g.ddr != nil && plain && t.qtype == dnsmessage.TypeSVCB && t.Name+"." == ddrDesignated {
		return ownDDR
	}
	if g.names != nil {
		for local := range *g.names.table.Load() {
			if g.names.answer(t.wire, local, false) != nil {
				return ownName
			}
		}
	}
	return ""
}

// policyID is a layer's policy: the decider's "" is Baseline.
func policyID(id string) string { return cmp.Or(id, clientpolicy.Baseline) }

func (t *tracer) clients(tr decider.Trace, who *clientpolicy.Explanation) {
	details := TracedClient{Bypass: tr.Bypass, BlockingOff: tr.BlockingOff}
	if who != nil {
		details.Explanation = *who
	} else {
		details.Policies = []string{clientpolicy.Baseline}
	}
	status, code, params := Pass, "policies", map[string]string(nil)
	switch {
	case tr.Refused: // whoever asks
		t.add(SegmentClients, Skipped, "no_snapshot", nil, nil)
		return
	case tr.Unbuilt != "":
		t.add(SegmentClients, Unknown, "no_snapshot", nil, nil)
		return
	case tr.NoModule:
		t.add(SegmentClients, Skipped, "dnsbl_off", nil, nil)
		return
	case tr.Bypass != "":
		code, params = "bypassed", map[string]string{"by": tr.Bypass}
	case details.MACUnknown:
		status, code = Unknown, "mac_unknown"
	case tr.BlockingOff:
		code = "blocking_off"
	case !t.q.Client.IsValid():
		status, code = Skipped, "no_client"
	}
	t.add(SegmentClients, status, code, params, details)
}

// layers is what the policies' layers said of the name.
func (t *tracer) layers(tr decider.Trace) {
	said := make([]decider.AliasTrace, len(tr.Layers))
	for i, l := range tr.Layers {
		tr.Layers[i].Policy = policyID(l.Policy)
		if l.OverriddenBy != nil {
			tr.Layers[i].OverriddenBy.Policy = policyID(l.OverriddenBy.Policy)
		}
		said[i] = decider.AliasTrace{Policy: l.Policy, NameTrace: l.NameTrace}
	}
	switch {
	case tr.Refused:
		t.add(SegmentLayers, Failed, "no_snapshot", map[string]string{"reason": tr.Unbuilt}, nil)
		return
	case tr.Unbuilt != "":
		t.add(SegmentLayers, Unknown, "no_snapshot", map[string]string{"reason": tr.Unbuilt}, nil)
		return
	case tr.NoModule:
		t.add(SegmentLayers, Skipped, "dnsbl_off", nil, nil)
		return
	case tr.Control:
		t.add(SegmentLayers, Unknown, "control_command", nil, nil)
		return
	case tr.Bypass != "":
		t.add(SegmentLayers, Skipped, "bypassed", nil, nil)
		return
	}
	status, code, params := decided(nameDecided(tr), said)
	if code == "no_match" && tr.BlockingOff { // Baseline's lists are not asked
		status, code = Skipped, "blocking_off"
	}
	t.add(SegmentLayers, status, code, params, tr.Layers)
}

// nameDecided is what decided before anything was asked upstream.
func nameDecided(tr decider.Trace) decider.Decided {
	if i := slices.IndexFunc(tr.Layers, func(l decider.LayerTrace) bool { return l.Action != "" }); i >= 0 {
		return tr.Layers[i].Decided
	}
	return tr.Bypassed
}

// decided is the status and the code of a step that ended in d, or of what the layers said of its names when nothing decided.
func decided(d decider.Decided, said []decider.AliasTrace) (status StepStatus, code string, params map[string]string) {
	status, code = Pass, d.Action
	if d.Action == "" {
		if slices.ContainsFunc(said, func(a decider.AliasTrace) bool { return a.Alert != nil }) {
			return Alert, "idn_alert", nil
		}
		i := slices.IndexFunc(said, func(a decider.AliasTrace) bool { return a.Match != nil })
		if i < 0 {
			return Pass, "no_match", nil
		}
		code, d.Policy, d.Rule = "listed", said[i].Policy, said[i].Permit
		params = map[string]string{"policy": policyID(d.Policy), "match": said[i].Match.Entry}
		if said[i].Match.Feed != "" {
			params["feed"] = said[i].Match.Feed
		}
		if d.Rule != "" {
			params["rule"] = d.Rule
			params["permit"] = d.Rule
		}
		return Pass, code, params
	}
	if d.Action == "block" || d.Action == "noaaaa" {
		status = Blocked
	}
	params = map[string]string{"policy": policyID(d.Policy)}
	if d.Rule != "" {
		params["rule"] = d.Rule
	}
	return status, code, params
}

// resolution is what came back, asked or not; chainEnd is why the chain of CNAMEs has no end, "" when it has.
func (t *tracer) resolution(res *Resolution, asked, late bool) (chainEnd string) {
	switch {
	case !asked:
		t.add(SegmentResolution, Skipped, "not_needed", nil, nil)
		return ""
	case t.q.NoUpstream:
		t.add(SegmentResolution, Skipped, "resolve_off", nil, nil)
		t.unknown = append(t.unknown, SegmentResolution)
		return ""
	}
	last := res.Exchanges[len(res.Exchanges)-1]
	res.Chain, chainEnd = chain(last)
	status, code, params := Pass, "answered", map[string]string{"route": last.Route, "rcode": last.Rcode}
	switch {
	case late:
		status, code, params = Failed, "timeout", nil
	case last.Rcode == "":
		status, code, params = Failed, "no_answer", nil
	case !resolved(*res):
		status, code = Failed, "rcode"
	case last.Route == "local": // no server was asked (#4357)
		code = "local"
	}
	t.add(SegmentResolution, status, code, params, *res)
	return chainEnd
}

// resolved is whether the last exchange says what the name has.
func resolved(res Resolution) bool {
	n := len(res.Exchanges)
	return n > 0 && (res.Exchanges[n-1].Rcode == "NOERROR" || res.Exchanges[n-1].Rcode == "NXDOMAIN")
}

// chain is the CNAME targets of e's reply from the name asked on, and "loop" or "too_long" when they do not end.
func chain(e Exchange) (names []string, end string) {
	for name := e.Name; ; {
		i := slices.IndexFunc(e.Records, func(r Record) bool { return r.Type == "CNAME" && r.Name == name })
		if i < 0 {
			return names, ""
		}
		if name = e.Records[i].Data; name == e.Name || slices.Contains(names, name) {
			return names, "loop"
		}
		if len(names) == maxChain {
			return names, "too_long"
		}
		names = append(names, name)
	}
}

// aliases is what the layers said of the CNAME targets.
func (t *tracer) aliases(tr decider.Trace, res Resolution, chainEnd string) {
	before, d := nameDecided(tr), tr.Decided
	if d.Policy, before.Policy = policyID(d.Policy), policyID(before.Policy); d == before {
		d = decider.Decided{} // the name did, not a target
	}
	for i, a := range tr.Aliases {
		tr.Aliases[i].Policy = policyID(a.Policy)
	}
	status, code, params := decided(d, tr.Aliases)
	if code == "listed" && params["rule"] == "" && before.Action == "permit" {
		params["rule"] = before.Rule // what permits the name covers its targets
		params["permit"] = before.Rule
	}
	switch {
	case status != Blocked && chainEnd != "":
		status, code, params = Alert, chainEnd, nil
	case len(tr.Aliases) > 0:
	case !resolved(res):
		status, code = Skipped, "not_resolved"
	case len(res.Chain) == 0 && before.Action != "safesearch": // whose own CNAME is not in the chain
		status, code = Skipped, "no_cname"
	case tr.Unbuilt != "":
		status, code, params = Unknown, "no_snapshot", map[string]string{"reason": tr.Unbuilt}
	case tr.NoModule:
		status, code = Skipped, "dnsbl_off"
	case before.Action != "" || tr.Bypass != "":
		status, code = Skipped, "decided_before"
	case tr.Validated:
		status, code = Skipped, "not_judged"
	default:
		status, code = Skipped, "validation_off"
	}
	var details any
	if len(tr.Aliases) > 0 {
		details = tr.Aliases
	}
	t.add(SegmentCNAME, status, code, params, details)
}

// replied ends the trace in a.
func (t *tracer) replied(a Answer) Trace {
	status, code, params := Pass, "answered", map[string]string(nil)
	switch {
	case a.Action == "block" || a.Action == "noaaaa":
		status, code = Blocked, "blocked"
	case a.Rcode == "NXDOMAIN":
		code = "nxdomain"
	case a.Rcode != "NOERROR":
		status, code, params = Failed, "rcode", map[string]string{"rcode": a.Rcode}
	case !slices.ContainsFunc(a.Records, func(r Record) bool { return r.Type == t.Type || t.Type == "ANY" }):
		code = "nodata"
	case a.Action == "safesearch":
		code = "redirected"
	}
	return t.answer(status, code, params, a)
}

// questionOf is the name that wire asks, in lower case and without the trailing dot.
func questionOf(wire []byte) string {
	if m, err := dnswire.Parse(wire); err == nil && len(m.Questions) > 0 {
		return plainName(m.Questions[0].Name)
	}
	return ""
}

func plainName(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// answerOf is what reply holds; of none, or one that does not read, nothing but its RCODE.
func answerOf(reply []byte) (a Answer) {
	if len(reply) < 12 {
		return a
	}
	a.Rcode = forward.Rcode(reply)
	m, err := dnswire.Parse(reply)
	if err != nil {
		return a
	}
	for _, rr := range m.Answers {
		r := Record{Name: plainName(rr.Name), Type: dnswire.TypeStr(rr.Rtype), TTL: rr.TTL}
		switch dnsmessage.Type(rr.Rtype) {
		case dnsmessage.TypeCNAME:
			target, _ := dnswire.NameFromRdata(rr.Rdata)
			r.Data = plainName(target)
		case dnsmessage.TypeA, dnsmessage.TypeAAAA:
			if addr, ok := netip.AddrFromSlice(rr.Rdata); ok {
				r.Data, a.Addresses = addr.String(), append(a.Addresses, addr.Unmap()) // an IPv4-mapped one is reached over IPv4
			}
		}
		a.Records = append(a.Records, r)
	}
	return a
}
