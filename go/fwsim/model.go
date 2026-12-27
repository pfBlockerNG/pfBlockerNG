// Package fwsim says what a firewall would do with a new connection, and which rule or route decides each step. It is pure: the caller
// gives it the ruleset and answers what only the platform knows. It is for new connections: whether one is already open, and so passes
// whatever the rules say, is the caller's to tell. pfSense and Andaru share it (#5138), so it knows neither pf nor nftables.
package fwsim

import "net/netip"

// Packet is the first packet of a new connection (for TCP a bare SYN), as a step sees it: after the translations before it.
type Packet struct {
	FromFirewall bool   // the firewall itself sends it; In is then empty
	In           string // the ingress interface
	Proto        uint8  // the IP protocol number
	Src, Dst     Endpoint
	ICMPType     uint8 // for ICMP and ICMPv6, of a message that opens a connection; so not 0, the answer to a ping
}

// Endpoint is an address and a port. A translation can leave either open, because the platform picks one when it happens.
type Endpoint struct {
	Addr  netip.Addr     // invalid: one of Among
	Among []netip.Prefix // what the platform picks from
	Port  Ports          // one port, or the range it is in; the zero value is any port but 0, or a protocol without ports
}

type Ports struct{ First, Last uint16 }

// Ruleset is what the platform evaluates at each point of the path, in order. A point without lists lets everything pass.
//
//	through the firewall:  Ingress, routing, Forward, Egress
//	to the firewall:       Ingress, routing, Local
//	from the firewall:     routing, Output, Egress
type Ruleset struct {
	Ingress, Local, Forward, Output, Egress []List

	// Under is, by the name of an interface, such as a tunnel's, the one between it and the wire that its traffic passes too.
	Under map[string]Under
}

// Under is the interface under another, and what the rules see of the traffic there.
type Under struct {
	In     string // the rules at Ingress see the packet on this one instead; "": on its own
	WhyIn  string // a code for why it is not known where they do
	Out    string // the rules at Egress see it here again after its own, as if it came in here, unless the pass there is kept (Rule.Keeps); "": they do not
	WhyOut string // a code for why it may not get past its own interface
}

// List is one ordered list of rules. The last matching rule decides, unless one with Final ends the list first. Drop and Reject end the
// path; else the next list follows. Translation lists are at Ingress, for the destination, and at Egress, for the source. Those of one point
// are alternatives: once a rule with Translate decided one, the others are skipped.
type List struct {
	Kind      Kind
	Rules     []Rule
	Default   Action // when no rule decides: in a Filter list, and only there, not None
	DefaultID string // the platform's key for that policy
}

type Kind uint8

const (
	Filter Kind = iota
	Translation
)

type Rule struct {
	ID     string // the platform's own key, handed back untouched; the evaluator never compares it
	Label  string // human-readable rule description from the platform, if available
	Match  Match
	Action Action
	Final  bool // ends the list, or its Group, when the rule matches

	// Group is what holds the rule in a Translation list, such as an anchor, where versions of the platform differ on whether a match in it
	// is final. It ends the group, and when a later rule outside the group matches too, which of them decides is unknown.
	Group string

	SetTag     string   // at every match, also when another rule decides
	Translate  *Rewrite // in a Translation list, for a rule with Final and without an action
	SkipFilter bool     // with Translate, when it changed the packet: the Filter lists after it at this point are skipped
	Gateways   []Route  // for Pass, when the rule decides, at Ingress for the routing table's answer and at Egress for the route; of several the platform picks one
	Reset      bool     // with Reject: TCP is refused with a reset
	Keeps      Keeps    // for Pass, when the rule decides at Egress and an interface is under that of the route

	Unknown string // a code for why the effect or a condition cannot be told. Match holds what is known.
	Assumes string // a code for what the answer takes for granted, such as a connection limit that is not reached
}

// Keeps is where the platform keeps that it passed the connection, so that it asks no rules there for the same packet again.
type Keeps uint8

const (
	KeepsNothing    Keeps = iota // unless a translation changed the packet: that is kept everywhere
	KeepsHere                    // on the interface of the route
	KeepsEverywhere              // on the one under it too
)

type Action uint8

const (
	None Action = iota // decides nothing: goes on, or with Final leaves the list
	Pass
	Drop
	Reject
)

// Match is the conditions of a rule. Each field is a list of conditions that must all hold, so nil always does.
type Match struct {
	In, Out  []Names // interfaces
	Src, Dst []Addrs
	Tag      []Names
	DNAT     bool // only a connection whose destination was translated

	// Of these one must hold; nil always does, and an empty one never.
	Proto            []uint8
	SrcPort, DstPort []Ports
	ICMPType         []uint8
	Family           uint8 // 4, 6, or 0 for both
}

// Names holds for any of the names, or with Not for all others. Without names it holds for none, or with Not for all.
type Names struct {
	Not bool
	Any []string
}

// Addrs is the same for addresses.
type Addrs struct {
	Not bool
	Any []Addr
}

// Addr is a range, or a set the platform knows by name: a table, a pfBlockerNG list, the firewall's own addresses.
type Addr struct {
	First, Last netip.Addr
	Set         string
}

// Rewrite changes an address and a port. It changes the port of TCP, UDP and SCTP alike: where the platform keeps SCTP's, as pf does, that
// takes a rule of its own without Port.
type Rewrite struct {
	To         []netip.Prefix // the platform picks an address in them; nil keeps the address
	KeepHost   bool           // with one To: only the network changes (1:1 NAT, NPt)
	Masquerade bool           // at Egress, instead of To: Route.Source
	Port       Ports          // the platform picks a port in it, and one port is First and Last; the zero value keeps the port
	PortFrom   uint16         // at Ingress, not 0: the port keeps its distance, PortFrom becomes Port.First, and past Port.Last it starts again
}

// Env answers what only the platform knows. All answers are from the moment of the ruleset.
type Env interface {
	// Holds is whether the set holds the address. Iface is for sets that depend on the interface: the one the packet
	// comes in on, or at Output and Egress the one it leaves by.
	Holds(set string, a netip.Addr, iface string) Holding
	// Route is where the routing table sends the packet: one route, or its next hops when the platform picks one of several.
	Route(p Packet) []Route
}

type Holding struct {
	Is    Truth
	Entry netip.Prefix // what in the set holds the address, when the platform can tell
	Why   string       // a code, for Maybe
}

type Truth uint8

const (
	Maybe Truth = iota
	No
	Yes
)

type Route struct {
	ID      string
	Kind    RouteKind
	Out     string     // the egress interface
	NextHop netip.Addr // invalid: on the link
	Source  netip.Addr // the address of a masquerade; invalid: not known
	Why     string     // a code, for RouteUnknown
}

type RouteKind uint8

const (
	RouteUnknown RouteKind = iota
	RouteNone              // no route, or an unreachable one
	RouteLocal             // an address of the firewall
	RouteForward
)

type Result struct {
	Verdict Verdict
	Steps   []Step
	After   Packet
}

type Verdict uint8

const (
	VerdictUnknown Verdict = iota
	Passed
	Blocked
	Rejected
	NoRoute
)

// Step is one list, or the routing, or what Under says of an interface: then it has a Why and no rule. Lists that were skipped have none. Platforms write their sentences from it.
type Step struct {
	Point   Point
	Kind    StepKind
	Action  Action
	Rule    string   // ID of what decided: a rule, the list's default or the route; with Why, the rule that cannot be told
	Label   string   `json:",omitempty"` // human-readable description of Rule, if available
	Why     string   // a code for why the step is unknown, "" when it is known
	Default bool     // the list's default decided
	Reset   bool     // a Reject answers with a TCP reset
	Also    []string // IDs of other rules that had an effect
	Sets    []InSet  // the sets that Rule asked
	Assumes []string
	Routes  []Route // the routing, or the gateways of the rule; several: the platform picks one
	After   Packet  // the packet as this step left it
}

type Point uint8

const (
	Ingress Point = iota
	Routing
	Local
	Forward
	Output
	Egress
)

type StepKind uint8

const (
	StepFilter StepKind = iota
	StepTranslation
	StepRoute
)

type InSet struct {
	Set  string
	Addr netip.Addr
	Holding
}

// AssumesSource is the evaluator's own code for Step.Assumes: the interface of a masquerade has an address, but which is not known.
const AssumesSource = "source_address"

// The evaluator's own codes for Step.Why.
const (
	WhySourcePort   = "source_port"    // a rule asks for the source port, which is not known
	WhyPort         = "port"           // the same for a destination port
	WhyAddress      = "address"        // a translation left the address open
	WhySet          = "set"            // a set could not say, and gave no code
	WhyTranslation  = "translation"    // the translation does not fit the packet
	WhyMayNotChange = "may_not_change" // the platform may pick what the packet already has, and a rule asks whether it was translated
	WhyRoute        = "route"          // the route is not known, and has no code
	WhyOneOf        = "one_of_routes"  // the platform picks one of Step.Routes
	WhyOrder        = "order"          // rules in and outside a group match, and the platform's version says which decides
	WhyToItself     = "to_itself"      // the firewall's traffic to its own address
	WhyPassedTwice  = "passed_twice"   // what the platform keeps of the pass on one interface is in the way on the one under it, or may be: then it drops the packet
)
