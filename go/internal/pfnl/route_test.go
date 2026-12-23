package pfnl

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"
)

// The answers are laid out as dump_px and dump_rc_nhg of FreeBSD's sys/netlink/route/rt.c do.
func TestTheRouteToAnAddress(t *testing.T) {
	raw := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	rtmsg := func(family, bits uint8) []byte { return []byte{family, bits, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0} }
	member := func(iface uint32, attrs ...[]byte) []byte {
		b := le.AppendUint32(nil, iface)
		b = append(b, bytes.Join(attrs, nil)...)
		return append(le.AppendUint16(nil, uint16(4+len(b))), append([]byte{0, 1}, b...)...)
	}
	a := netip.MustParseAddr
	for name, c := range map[string]struct {
		ask    string
		answer [][]byte
		dst    string
		hops   []Hop
	}{
		"through a gateway": {"8.8.8.8", [][]byte{rtmsg(inet, 0), attr(1, raw("0.0.0.0")), attr(5, raw("192.0.2.1")), u32(14, 0x803), u32(4, 1)},
			"0.0.0.0/0", []Hop{{Iface: 1, Gateway: a("192.0.2.1"), Flags: 0x803}}},
		"on the link": {"192.0.2.7", [][]byte{rtmsg(inet, 24), attr(1, raw("192.0.2.0")), u32(14, 0x1), u32(4, 1)},
			"192.0.2.0/24", []Hop{{Iface: 1, Flags: 0x1}}},
		"IPv6": {"2001:db8::7", [][]byte{rtmsg(inet6, 32), attr(1, raw("2001:db8::")), attr(5, raw("fe80::1")), u32(14, 0x3), u32(4, 2)},
			"2001:db8::/32", []Hop{{Iface: 2, Gateway: a("fe80::1"), Flags: 0x3}}},
		"IPv4 through an IPv6 gateway": {"8.8.8.8", [][]byte{rtmsg(inet, 0), attr(1, raw("0.0.0.0")), attr(18, append([]byte{inet6}, raw("fe80::1")...)),
			u32(14, 0x3), u32(4, 1)}, "0.0.0.0/0", []Hop{{Iface: 1, Gateway: a("fe80::1"), Flags: 0x3}}},
		// the kernel marks the list as nested; the route's own gateway and interface are of one member; a member names its flags when they differ from the route's
		"several next hops": {"198.51.100.9", [][]byte{rtmsg(inet, 24), attr(1, raw("198.51.100.0")), attr(5, raw("192.0.2.1")), u32(14, 0x803), u32(4, 1),
			nest(9|0x8000, member(1, attr(5, raw("192.0.2.1")), u32(6, 1)), member(2, attr(5, raw("10.0.0.1")), u32(14, 0x807), u32(6, 1)))},
			"198.51.100.0/24", []Hop{{Iface: 1, Gateway: a("192.0.2.1"), Flags: 0x803}, {Iface: 2, Gateway: a("10.0.0.1"), Flags: 0x807}}},
	} {
		conn := routeConn(t, c.ask, func(seq uint32) [][]byte { return [][]byte{message(24, seq, c.answer...), status(seq, 0)} })
		dst, hops, err := conn.Route(a(c.ask))
		if err != nil || dst.String() != c.dst || !slices.Equal(hops, c.hops) {
			t.Errorf("%s: got %v by %+v, %v, want %s by %+v", name, dst, hops, err, c.dst, c.hops)
		}
	}

	conn := routeConn(t, "8.8.8.8", func(seq uint32) [][]byte { return [][]byte{status(seq, syscall.ESRCH)} })
	if _, _, err := conn.Route(a("8.8.8.8")); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("no route: %v, want ESRCH", err)
	}

	good := [][]byte{rtmsg(inet, 24), attr(1, raw("198.51.100.0")), u32(14, 1), u32(4, 1)}
	for name, body := range map[string][][]byte{
		"no destination":               {rtmsg(inet, 24), u32(4, 1)},
		"a destination cut off":        {rtmsg(inet, 24), attr(1, []byte{1, 2}), u32(4, 1)},
		"a prefix too long":            {rtmsg(inet, 33), attr(1, raw("198.51.100.0")), u32(4, 1)},
		"a header cut off":             {{inet, 24}},
		"a gateway cut off":            append(slices.Clone(good), attr(5, []byte{1, 2})),
		"another gateway cut off":      append(slices.Clone(good), attr(18, []byte{inet6, 1})),
		"no member":                    append(slices.Clone(good), nest(9)),
		"a member cut off":             append(slices.Clone(good), attr(9, []byte{8, 0, 0, 1})),
		"a member too short":           append(slices.Clone(good), attr(9, []byte{4, 0, 0, 1, 1, 0, 0, 0})),
		"a member too long":            append(slices.Clone(good), attr(9, []byte{12, 0, 0, 1, 1, 0, 0, 0})),
		"a member's attribute cut off": append(slices.Clone(good), nest(9, member(1, []byte{8, 0, 5, 0}))),
		"a member's gateway cut off":   append(slices.Clone(good), nest(9, member(1, attr(5, []byte{1, 2})))),
	} {
		conn := routeConn(t, "198.51.100.9", func(seq uint32) [][]byte { return [][]byte{message(24, seq, body...), status(seq, 0)} })
		if dst, hops, err := conn.Route(a("198.51.100.9")); !errors.Is(err, errShort) {
			t.Errorf("%s: got %v by %+v, %v, want errShort", name, dst, hops, err)
		}
	}
}

// routeConn is a kernel that takes the question for the route to one address alone.
func routeConn(t *testing.T, ask string, answer func(seq uint32) [][]byte) *Conn {
	t.Helper()
	k := &kernel{}
	conn := k.conn()
	conn.send = func(m []byte) error {
		addr := netip.MustParseAddr(ask)
		family := uint8(inet)
		if addr.Is6() {
			family = inet6
		}
		header := append([]byte{family, uint8(addr.BitLen())}, make([]byte, 10)...)
		if want := message(26, le.Uint32(m[8:]), header, attr(1, addr.AsSlice())); !bytes.Equal(m[8:], want[8:]) || m[4] != 26 || m[6] != 1|4 {
			t.Errorf("asked %x, want %x with the flags of a request", m, want)
		}
		k.queue = answer(le.Uint32(m[8:]))
		return nil
	}
	return conn
}
