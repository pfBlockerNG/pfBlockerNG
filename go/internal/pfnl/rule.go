package pfnl

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
)

// Rule is one rule as pf has it. The numbers in it are pf's own (sys/netpfil/pf/pf.h).
type Rule struct {
	Nr      uint32
	Tracker uint32 // pfSense's number of the rule
	Labels  []string
	Action  uint8
	Dir     uint8 // 0 both, 1 in, 2 out
	Quick   bool
	Flags   uint32

	Iface, ReceivedOn   string // "" any; an interface or a group
	IfaceNot            bool
	ReceivedOnNot       bool
	Family              uint8 // 0 both, else FreeBSD's number
	Proto               uint8
	Src, Dst            Endpoint
	ICMPType, ICMPCode  uint16 // 0 any, else one more than the number
	Tagged              string
	TaggedNot           bool
	Tag                 string
	TCPFlags, TCPFlagOf uint8

	NatPass         bool
	NAT, RDR, Route Pool
	RouteKind       uint8
	State           uint8

	AnchorCall string // the anchor this rule steps into

	// Others has the number of each field with a value that Rule does not show and that can change what the rule does.
	Others []uint16
}

// PortPair is the one or two ports that a rule or a pool names.
type PortPair struct{ First, Last uint16 }

// Endpoint is one side of a rule's condition.
type Endpoint struct {
	Addr   Addr
	Not    bool
	PortOp uint8
	Ports  PortPair
}

// The types of an address, as pf numbers them (PF_ADDR_*).
const (
	AddrWithMask   = 0
	AddrNoRoute    = 1
	AddrIface      = 2
	AddrTable      = 3
	AddrURPFFailed = 4
	AddrRange      = 5
	AddrNone       = 6
)

// Addr is an address as a rule names it.
type Addr struct {
	Type       uint8    // AddrWithMask and so on
	Addr, Mask [16]byte // IPv4 uses the first 4; for a range they are its ends
	Name       string   // the interface or the table
	IfaceFlags uint8    // which of the interface's addresses
}

// Pool is what a translation or a route picks from.
type Pool struct {
	Targets []Target
	Ports   PortPair
	Opts    uint8
	MapE    bool
}

type Target struct {
	Addr   Addr
	Iface  string
	Family uint8 // FreeBSD's number
}

// Prefix is the network of an address with a mask. It is not ok for another type, or for a mask with holes, which a prefix cannot show.
func (a Addr) Prefix(family uint8) (p netip.Prefix, ok bool) {
	addr, mask := a.Addr[:], a.Mask[:]
	if family == inet {
		addr, mask = addr[:4], mask[:4]
	}
	n := 0
	for i, b := range mask {
		ones := bits.LeadingZeros8(^b)
		if b<<ones != 0 || ones > 0 && n != i*8 {
			return p, false
		}
		n += ones
	}
	ip, _ := netip.AddrFromSlice(addr)
	return netip.PrefixFrom(ip, n), a.Type == AddrWithMask
}

// harmless is the fields that do not change whether a new connection passes, or where it goes: counters, logging, queues, timeouts, the
// answer of a refusal, and what applies to the packets of an open connection.
var harmless = map[uint16]bool{
	fieldQueue:              true,
	fieldPriorityQueue:      true,
	fieldOverloadTable:      true,
	fieldTimeouts:           true,
	fieldDummynetPipe:       true,
	fieldDummynetReturnPipe: true,
	fieldDummynetFlags:      true,
	fieldCreatorUID:         true,
	fieldCreatorPID:         true,
	fieldReturnICMP:         true,
	fieldReturnICMP6:        true,
	fieldMaxMSS:             true,
	fieldScrubFlags:         true,
	fieldLog:                true,
	fieldLogIface:           true,
	fieldMinTTL:             true,
	fieldAllowOpts:          true,
	fieldReturnTTL:          true,
	fieldSetTOS:             true,
	fieldAnchorRelative:     true,
	fieldAnchorWildcard:     true,
	fieldFlush:              true,
	fieldSetPriority:        true,
	fieldSetPriorityReply:   true,
	fieldPacketsIn:          true,
	fieldPacketsOut:         true,
	fieldBytesIn:            true,
	fieldBytesOut:           true,
	fieldEvaluations:        true,
	fieldTimestamp:          true,
	fieldStatesNow:          true,
	fieldStatesTotal:        true,
	fieldSrcNodes:           true,
	fieldSrcNodesLimit:      true,
	fieldSrcNodesNAT:        true,
	fieldSrcNodesRoute:      true,
	fieldExpires:            true,
	fieldStateLimitAction:   true,
	fieldSourceLimitAction:  true,
}

// shown are the fields that Rule holds, and the old ICMP fields, which say the same as the new ones.
var shown = map[uint16]bool{
	fieldSrc:           true,
	fieldDst:           true,
	fieldTracker:       true,
	fieldLabels:        true,
	fieldIface:         true,
	fieldTag:           true,
	fieldTagged:        true,
	fieldRDR:           true,
	fieldNr:            true,
	fieldRuleFlags:     true,
	fieldAction:        true,
	fieldDir:           true,
	fieldQuick:         true,
	fieldIfaceNot:      true,
	fieldTaggedNot:     true,
	fieldNatPass:       true,
	fieldState:         true,
	fieldFamily:        true,
	fieldProto:         true,
	fieldOldICMPType:   true,
	fieldOldICMPCode:   true,
	fieldTCPFlags:      true,
	fieldTCPFlagOf:     true,
	fieldRouteKind:     true,
	fieldAnchorCall:    true,
	fieldReceivedOn:    true,
	fieldNAT:           true,
	fieldRoute:         true,
	fieldReceivedOnNot: true,
	fieldICMPType:      true,
	fieldICMPCode:      true,
}

func decodeRule(a attrs) (r Rule, err error) {
	r = Rule{
		Nr:            uint32(a.num(fieldNr)),
		Tracker:       uint32(a.num(fieldTracker)),
		Action:        uint8(a.num(fieldAction)),
		Dir:           uint8(a.num(fieldDir)),
		Quick:         a.num(fieldQuick) != 0,
		Flags:         uint32(a.num(fieldRuleFlags)),
		Iface:         a.text(fieldIface),
		IfaceNot:      a.num(fieldIfaceNot) != 0,
		ReceivedOn:    a.text(fieldReceivedOn),
		ReceivedOnNot: a.num(fieldReceivedOnNot) != 0,
		Family:        uint8(a.num(fieldFamily)),
		Proto:         uint8(a.num(fieldProto)),
		ICMPType:      uint16(a.num(fieldICMPType)),
		ICMPCode:      uint16(a.num(fieldICMPCode)),
		Tag:           a.text(fieldTag),
		Tagged:        a.text(fieldTagged),
		TaggedNot:     a.num(fieldTaggedNot) != 0,
		TCPFlags:      uint8(a.num(fieldTCPFlags)),
		TCPFlagOf:     uint8(a.num(fieldTCPFlagOf)),
		NatPass:       a.num(fieldNatPass) != 0,
		RouteKind:     uint8(a.num(fieldRouteKind)),
		State:         uint8(a.num(fieldState)),
		AnchorCall:    a.text(fieldAnchorCall),
	}
	labels, err := parse(a.get(fieldLabels))
	if err != nil {
		return r, err
	}
	const label = 1 // as each of them is numbered
	for i := range labels {
		r.Labels = append(r.Labels, labels[i:].text(label))
	}
	for _, e := range []struct {
		id uint16
		to *Endpoint
	}{{fieldSrc, &r.Src}, {fieldDst, &r.Dst}} {
		if *e.to, err = decodeEndpoint(a.get(e.id)); err != nil {
			return r, err
		}
	}
	for _, p := range []struct {
		id uint16
		to *Pool
	}{{fieldRDR, &r.RDR}, {fieldNAT, &r.NAT}, {fieldRoute, &r.Route}} {
		if *p.to, err = decodePool(a.get(p.id)); err != nil {
			return r, err
		}
	}
	for _, f := range a {
		if shown[f.id] || harmless[f.id] || !set(f) {
			continue
		}
		r.Others = append(r.Others, f.id)
	}
	return r, nil
}

// set is whether a field that Rule does not show has a value that changes the rule. A field that this package does not know counts.
func set(f field) bool {
	switch f.id {
	case fieldRoutingTable:
		const ofPacket = math.MaxUint32 // −1
		return attrs{f}.num(f.id) != ofPacket
	case fieldUID, fieldGID: // a range of users and how to compare with it
		const op = 3
		in, err := parse(f.value)
		return err != nil || in.num(op) != 0
	case fieldPacketRate: // the limit, the seconds and the count so far
		const limit = 1
		in, err := parse(f.value)
		return err != nil || in.num(limit) != 0
	}
	return len(bytes.Trim(f.value, "\x00")) > 0
}

func decodeEndpoint(b []byte) (e Endpoint, err error) {
	const addr, firstPort, lastPort, not, portOp = 1, 2, 3, 4, 5
	a, err := parse(b)
	if err != nil {
		return e, err
	}
	e.Not, e.PortOp = a.num(not) != 0, uint8(a.num(portOp))
	port := func(id uint16) uint16 {
		if p := a.get(id); len(p) == 2 {
			return binary.BigEndian.Uint16(p) // as in a packet, unlike all other numbers
		}
		return 0
	}
	e.Ports = PortPair{First: port(firstPort), Last: port(lastPort)}
	e.Addr, err = decodeAddr(a.get(addr))
	return e, err
}

func decodeAddr(b []byte) (w Addr, err error) {
	const addr, mask, iface, table, kind, ifaceFlags = 1, 2, 3, 4, 5, 6
	a, err := parse(b)
	if err != nil {
		return w, err
	}
	copy(w.Addr[:], a.get(addr))
	copy(w.Mask[:], a.get(mask))
	w.Type, w.IfaceFlags = uint8(a.num(kind)), uint8(a.num(ifaceFlags))
	w.Name = a.text(iface)
	if w.Name == "" {
		w.Name = a.text(table)
	}
	return w, nil
}

// decodePool leaves the targets out: pf does not send them with the rule.
func decodePool(b []byte) (p Pool, err error) {
	const firstPort, lastPort, opts, mapEPorts = 4, 5, 6, 7
	const mapEOffset = 1 // set for a rule with MAP-E
	a, err := parse(b)
	if err != nil {
		return p, err
	}
	mapE, err := parse(a.get(mapEPorts))
	p.Ports, p.Opts, p.MapE = PortPair{First: uint16(a.num(firstPort)), Last: uint16(a.num(lastPort))}, uint8(a.num(opts)), mapE.num(mapEOffset) != 0
	return p, err
}

func decodeTarget(b []byte) (t Target, err error) {
	const addr, iface, family = 1, 2, 3
	a, err := parse(b)
	if err != nil {
		return t, err
	}
	t.Iface, t.Family = a.text(iface), uint8(a.num(family))
	t.Addr, err = decodeAddr(a.get(addr))
	return t, err
}
