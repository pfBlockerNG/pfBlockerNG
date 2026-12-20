// Package fwsim says what a firewall would do with a new connection, and which rule or route decides each step. It is pure: the caller
// gives it the ruleset and answers what only the platform knows. pfSense and Andaru share it (#5138), so it knows neither pf nor nftables.
package fwsim

import "net/netip"

// Packet is the first packet of a new connection (for TCP a bare SYN), as a step sees it: after the translations before it.
type Packet struct {
	FromFirewall bool   // the firewall itself sends it; In is then empty
	In           string // the ingress interface
	Proto        uint8  // the IP protocol number
	Src, Dst     Endpoint
	ICMP         *ICMP // for ICMP and ICMPv6
}

// Endpoint is an address and a port. A translation can leave either open, because the platform picks one when it happens.
type Endpoint struct {
	Addr  netip.Addr     // invalid: one of Among
	Among []netip.Prefix // what the platform picks from
	Port  Ports          // one port, or the range it is in; the zero value is any port but 0, or a protocol without ports
}

type ICMP struct{ Type, Code uint8 }

type Ports struct{ First, Last uint16 }

// Ruleset is what the platform evaluates at each point of the path, in order. A point without lists lets everything pass.
//
//	through the firewall:  Ingress, routing, Forward, Egress
//	to the firewall:       Ingress, routing, Local
//	from the firewall:     routing, Output, Egress
type Ruleset struct {
	Ingress, Local, Forward, Output, Egress []List
}

// List is one ordered list of rules. The last matching rule decides, unless one with Final ends the list first. Drop and Reject end the
// path; else the next list follows. The Translation lists of a point are alternatives: once a rule with Translate decided one, the
// others of that point are skipped.
type List struct {
	Kind      Kind
	Rules     []Rule
	Default   Action // when no rule decides; a Filter list must have one
	DefaultID string // the platform's key for that policy
}

type Kind uint8

const (
	Filter Kind = iota
	Translation
)

type Rule struct {
	ID     string // the platform's own key, handed back untouched; the evaluator never compares it
	Match  Match
	Action Action
	Final  bool // ends the list when the rule matches

	SetTag     string     // at every match, also when another rule decides
	Translate  *Translate // when the rule decides; for None at the match
	SkipFilter bool       // with Translate, when it changed the packet: the Filter lists of this point are skipped
	Gateways   []Route    // when the rule decides, at Ingress for the routing table's answer and at Egress for the route; of several the platform picks one
	Reset      bool       // with Reject: TCP is refused with a reset

	Unknown string // a code for why the effect or a condition cannot be told. Match holds what is known.
	Assumes string // a code for what the answer takes for granted, such as a connection limit that is not reached
}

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
	ICMP             []ICMPMatch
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

type ICMPMatch struct {
	Type    uint8
	Code    uint8
	HasCode bool // false: any code
}

// Translate changes the packet. A nil side stays as it is.
type Translate struct{ Src, Dst *Rewrite }

type Rewrite struct {
	To         []netip.Prefix // the platform picks an address in them; nil keeps the address
	KeepHost   bool           // with one To: only the network changes (1:1 NAT, NPt)
	Masquerade bool           // instead of To: Route.Source
	Port       Ports          // the platform picks a port in it; the zero value keeps the port
	PortFrom   uint16         // not 0: the port keeps its distance, PortFrom becomes Port.First, and past Port.Last it starts again
}

// Env answers what only the platform knows. All answers are from the moment of the ruleset.
type Env interface {
	// Holds is whether the set holds the address. In is the ingress interface, for sets that depend on it.
	Holds(set string, a netip.Addr, in string) Holding
	// Route is where the routing table sends the packet.
	Route(p Packet) Route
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

// Step is one list, or the routing. Lists that were skipped have none. Platforms write their sentences from it.
type Step struct {
	Point   Point
	Kind    StepKind
	Action  Action
	Rule    string   // ID of what decided: a rule, the list's default or the route; with Why, the rule that cannot be told
	Why     string   // a code for why the step is unknown, "" when it is known
	Default bool     // the list's default decided
	Reset   bool     // a Reject answers with a TCP reset
	Also    []string // IDs of other rules that had an effect
	Sets    []InSet  // the sets the deciding rule asked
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

// The evaluator's own codes for Step.Why.
const (
	WhySourcePort  = "source_port"   // a rule asks for the source port, which is not known
	WhyPort        = "port"          // the same for a destination port
	WhyAddress     = "address"       // a translation left the address open
	WhySet         = "set"           // a set could not say, and gave no code
	WhyTranslation = "translation"   // the translation does not fit the packet
	WhyRoute       = "route"         // the route is not known, and has no code
	WhyOneOf       = "one_of_routes" // the platform picks one of Step.Routes
	WhyToItself    = "to_itself"     // the firewall's traffic to its own address
)
