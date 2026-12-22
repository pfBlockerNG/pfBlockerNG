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
// address without a route is syscall.ESRCH. The numbers are those of FreeBSD's sys/netlink/route/route.h.
func (c *Conn) Route(a netip.Addr) (dst netip.Prefix, hops []Hop, err error) {
	const getRoute, newRoute = 26, 24
	header := make([]byte, 12) // rtmsg: the family, the length of the prefix, and what a question leaves out
	header[0], header[1] = inet, uint8(a.BitLen())
	if a.Is6() {
		header[0] = inet6
	}
	h, answer, err := c.exchange(getRoute, newRoute, header, attr(attrDst, a.AsSlice()))
	if err == nil {
		dst, hops, err = decodeRoute(int(h[1]), answer)
	}
	if err != nil {
		return dst, nil, fmt.Errorf("the route to %v: %w", a, err)
	}
	return dst, hops, nil
}

const attrDst, attrIface, attrGateway, attrMultipath, attrFlags, attrVia = 1, 4, 5, 9, 14, 18

func decodeRoute(bits int, a attrs) (dst netip.Prefix, hops []Hop, err error) {
	to, _ := netip.AddrFromSlice(a.get(attrDst))
	if dst = netip.PrefixFrom(to, bits); !dst.IsValid() {
		return dst, nil, errShort
	}
	route, err := decodeHop(uint32(a.num(attrIface)), a, 0)
	members := a.get(attrMultipath)
	if members == nil || err != nil {
		return dst, []Hop{route}, err
	}
	for ok := true; ok; ok = len(members) > 0 { // rtnexthop: its length, flags, weight and interface, then attributes
		if len(members) < 8 {
			return dst, nil, errShort
		}
		n := int(le.Uint16(members))
		if n < 8 || n > len(members) {
			return dst, nil, errShort
		}
		attrs, err := parse(members[8:n])
		if err != nil {
			return dst, nil, err
		}
		hop, err := decodeHop(le.Uint32(members[4:]), attrs, route.Flags)
		if err != nil {
			return dst, nil, err
		}
		hops = append(hops, hop)
		members = members[min((n+3)&^3, len(members)):]
	}
	return dst, hops, nil
}

// decodeHop reads the gateway and the flags; without flags, they are the route's.
func decodeHop(iface uint32, a attrs, flags uint32) (Hop, error) {
	h := Hop{Iface: iface, Flags: flags}
	if a.get(attrFlags) != nil {
		h.Flags = uint32(a.num(attrFlags))
	}
	gw := a.get(attrGateway)
	if via := a.get(attrVia); len(via) > 0 { // of the other family: the family, then the address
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
