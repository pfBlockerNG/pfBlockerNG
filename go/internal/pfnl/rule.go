package pfnl

import (
	"bytes"
	"encoding/binary"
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

// Endpoint is one side of a rule's condition.
type Endpoint struct {
	Addr   Addr
	Not    bool
	PortOp uint8
	Ports  [2]uint16
}

// Addr is an address as a rule names it.
type Addr struct {
	Type       uint8    // pf's number: 0 address with mask, 2 interface, 3 table, 5 range
	Addr, Mask [16]byte // IPv4 uses the first 4; for a range they are its ends
	Name       string   // the interface or the table
	IfaceFlags uint8    // which of the interface's addresses
}

// Pool is what a translation or a route picks from.
type Pool struct {
	Targets []Target
	Ports   [2]uint16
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
	return netip.PrefixFrom(ip, n), a.Type == 0
}

// harmless is the fields that do not change whether a new connection passes, or where it goes: counters, logging, queues, timeouts, the
// answer of a refusal, and what applies to the packets of an open connection.
var harmless = map[uint16]bool{
	6: true, 7: true, 10: true, 14: true, 20: true, 21: true, 22: true, 25: true, 26: true, 27: true, 28: true, 29: true, 30: true,
	36: true, 37: true, 49: true, 50: true, 52: true, 54: true, 55: true, 56: true, 57: true, 59: true, 60: true, 63: true, 64: true,
	65: true, 66: true, 67: true, 68: true, 69: true, 70: true, 71: true, 79: true, 80: true, 81: true, 86: true, 89: true, 90: true,
}

// shown are the fields that Rule holds.
var shown = map[uint16]bool{1: true, 2: true, 3: true, 4: true, 5: true, 8: true, 9: true, 11: true, 23: true, 33: true, 34: true, 35: true,
	38: true, 39: true, 40: true, 41: true, 42: true, 43: true, 44: true, 45: true, 46: true, 47: true, 48: true, 51: true, 72: true,
	73: true, 75: true, 77: true, 78: true, 84: true, 85: true}

func decodeRule(a attrs) (r Rule, err error) {
	r = Rule{
		Nr: uint32(a.num(23)), Tracker: uint32(a.num(3)), Action: uint8(a.num(34)), Dir: uint8(a.num(35)), Quick: a.num(38) != 0,
		Flags: uint32(a.num(33)), Iface: a.text(5), IfaceNot: a.num(39) != 0, ReceivedOn: a.text(73), ReceivedOnNot: a.num(78) != 0,
		Family: uint8(a.num(43)), Proto: uint8(a.num(44)), ICMPType: uint16(a.num(84)), ICMPCode: uint16(a.num(85)),
		Tag: a.text(8), Tagged: a.text(9), TaggedNot: a.num(40) != 0, TCPFlags: uint8(a.num(47)), TCPFlagOf: uint8(a.num(48)),
		NatPass: a.num(41) != 0, RouteKind: uint8(a.num(51)), State: uint8(a.num(42)), AnchorCall: a.text(72),
	}
	labels, err := parse(a.get(4))
	if err != nil {
		return r, err
	}
	for i := range labels {
		r.Labels = append(r.Labels, labels[i:].text(1))
	}
	for _, e := range []struct {
		id uint16
		to *Endpoint
	}{{1, &r.Src}, {2, &r.Dst}} {
		if *e.to, err = decodeEndpoint(a.get(e.id)); err != nil {
			return r, err
		}
	}
	for _, p := range []struct {
		id uint16
		to *Pool
	}{{11, &r.RDR}, {75, &r.NAT}, {77, &r.Route}} {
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
	const rtable, uid, gid, rate = 13, 31, 32, 82
	switch f.id {
	case rtable: // −1 is the routing table of the packet
		return attrs{f}.num(f.id) != 0xffffffff
	case uid, gid: // a range of users and how to compare with it
		in, err := parse(f.value)
		return err != nil || in.num(3) != 0
	case rate: // the limit, the seconds and the count so far
		in, err := parse(f.value)
		return err != nil || in.num(1) != 0
	}
	return len(bytes.Trim(f.value, "\x00")) > 0
}

func decodeEndpoint(b []byte) (e Endpoint, err error) {
	a, err := parse(b)
	if err != nil {
		return e, err
	}
	e.Not, e.PortOp = a.num(4) != 0, uint8(a.num(5))
	for i := range e.Ports {
		if p := a.get(uint16(2 + i)); len(p) == 2 {
			e.Ports[i] = binary.BigEndian.Uint16(p) // as in a packet, unlike all other numbers
		}
	}
	e.Addr, err = decodeAddr(a.get(1))
	return e, err
}

func decodeAddr(b []byte) (w Addr, err error) {
	a, err := parse(b)
	if err != nil {
		return w, err
	}
	copy(w.Addr[:], a.get(1))
	copy(w.Mask[:], a.get(2))
	w.Type, w.IfaceFlags = uint8(a.num(5)), uint8(a.num(6))
	w.Name = a.text(3)
	if w.Name == "" {
		w.Name = a.text(4)
	}
	return w, nil
}

// decodePool leaves the targets out: pf does not send them with the rule.
func decodePool(b []byte) (p Pool, err error) {
	a, err := parse(b)
	if err != nil {
		return p, err
	}
	mapE, err := parse(a.get(7))
	p.Ports, p.Opts, p.MapE = [2]uint16{uint16(a.num(4)), uint16(a.num(5))}, uint8(a.num(6)), mapE.num(1) != 0
	return p, err
}

func decodeTarget(b []byte) (t Target, err error) {
	a, err := parse(b)
	if err != nil {
		return t, err
	}
	t.Iface, t.Family = a.text(2), uint8(a.num(3))
	t.Addr, err = decodeAddr(a.get(1))
	return t, err
}
