package pfnl

import (
	"fmt"
	"net/netip"
)

// Hop is a next hop of a route.
type Hop struct {
	Iface   uint32     // the index of the interface
	Gateway netip.Addr // invalid: on the link
	Flags   uint32     // RTF_ of FreeBSD's net/route.h
}

// DialRoutes is for Route alone.
func DialRoutes() (*Conn, error) {
	const netlinkRoute = 0
	return socket(netlinkRoute)
}

// Route is the destination of the routing table's route to the address and its next hops, of which the kernel picks one for each flow. An
// address without a route is syscall.ESRCH. The numbers are those of FreeBSD's sys/netlink/route/route.h. A kernel
// before FreeBSD's 84bb3648d215 (April 2026) picks one next hop itself and names no other; no pfSense that this branch supports has one.
func (c *Conn) Route(a netip.Addr) (dst netip.Prefix, hops []Hop, err error) {
	const getRoute, newRoute = 26, 24
	const rtmsgLen, family, prefixLen = 12, 0, 1 // rtmsg and its first two bytes; a question leaves the others out
	header := make([]byte, rtmsgLen)
	header[family], header[prefixLen] = inet, uint8(a.BitLen())
	if a.Is6() {
		header[family] = inet6
	}
	h, answer, err := c.exchange(getRoute, newRoute, header, attr(rtaDst, a.AsSlice()))
	if err == nil {
		dst, hops, err = decodeRoute(int(h[prefixLen]), answer)
	}
	if err != nil {
		return dst, nil, fmt.Errorf("the route to %v: %w", a, err)
	}
	return dst, hops, nil
}

const rtaDst, rtaIface, rtaGateway, rtaMultipath, rtaFlags, rtaVia = 1, 4, 5, 9, 14, 18

func decodeRoute(bits int, a attrs) (dst netip.Prefix, hops []Hop, err error) {
	to, _ := netip.AddrFromSlice(a.get(rtaDst))
	if dst = netip.PrefixFrom(to, bits); !dst.IsValid() {
		return dst, nil, errShort
	}
	route, err := decodeHop(uint32(a.num(rtaIface)), a, 0)
	members := a.get(rtaMultipath)
	if members == nil || err != nil {
		return dst, []Hop{route}, err
	}
	const nextHopHeader, nextHopIface = 8, 4 // rtnexthop: its length, flags, weight and interface, then attributes
	for {
		if len(members) < nextHopHeader {
			return dst, nil, errShort
		}
		n := int(le.Uint16(members))
		if n < nextHopHeader || n > len(members) {
			return dst, nil, errShort
		}
		member, err := parse(members[nextHopHeader:n])
		if err != nil {
			return dst, nil, err
		}
		hop, err := decodeHop(le.Uint32(members[nextHopIface:]), member, route.Flags)
		if err != nil {
			return dst, nil, err
		}
		hops = append(hops, hop)
		if members = members[min(align(n), len(members)):]; len(members) == 0 {
			return dst, hops, nil
		}
	}
}

// decodeHop reads the gateway and the flags; without flags, they are the route's.
func decodeHop(iface uint32, a attrs, flags uint32) (Hop, error) {
	h := Hop{Iface: iface, Flags: flags}
	if a.get(rtaFlags) != nil {
		h.Flags = uint32(a.num(rtaFlags))
	}
	gw := a.get(rtaGateway)
	if via := a.get(rtaVia); len(via) > 0 { // of the other family: the family, then the address
		gw = via[1:]
	}
	if gw != nil {
		var ok bool
		if h.Gateway, ok = netip.AddrFromSlice(gw); !ok {
			return h, errShort
		}
	}
	return h, nil
}
