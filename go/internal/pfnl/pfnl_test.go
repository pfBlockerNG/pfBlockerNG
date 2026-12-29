package pfnl

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"syscall"
	"testing"
)

const pfctl = 19 // the number that the fake kernel gives pf's commands

// kernel answers as FreeBSD's does: a message with the answer, then a status.
type kernel struct {
	answer func(cmd byte, a attrs) ([][]byte, syscall.Errno)
	closed bool
	queue  [][]byte
}

func message(kind uint16, seq uint32, body ...[]byte) []byte {
	b := bytes.Join(body, nil)
	m := le.AppendUint32(nil, uint32(16+len(b)))
	m = le.AppendUint16(m, kind)
	m = le.AppendUint16(m, 0)
	m = le.AppendUint32(m, seq)
	m = le.AppendUint32(m, 0)
	m = append(m, b...)
	return append(m, make([]byte, -len(m)&3)...)
}

func status(seq uint32, e syscall.Errno) []byte {
	return message(2, seq, le.AppendUint32(nil, uint32(e)), make([]byte, 16))
}

func (k *kernel) conn() *Conn {
	return &Conn{
		send: func(m []byte) error {
			seq, family := le.Uint32(m[8:]), le.Uint16(m[4:])
			if int(le.Uint32(m)) != len(m) || le.Uint16(m[6:]) != 1|4 {
				return errors.New("a question that the kernel would not take")
			}
			a, err := parse(m[20:])
			if err != nil {
				return err
			}
			if family == 16 {
				if m[16] != 3 || a.text(2) != "pfctl" {
					return errors.New("not the question for the number of pf's commands")
				}
				k.queue = append(k.queue, message(16, seq, []byte{1, 2, 0, 0}, attr(1, le.AppendUint16(nil, pfctl))), status(seq, 0))
				return nil
			}
			if family != pfctl {
				return errors.New("another family")
			}
			body, e := k.answer(m[16], a)
			if body != nil {
				k.queue = append(k.queue, message(pfctl, seq, append([][]byte{{m[16], 1, 0, 0}}, body...)...))
			}
			k.queue = append(k.queue, status(seq, e))
			return nil
		},
		recv: func() ([]byte, error) {
			if len(k.queue) == 0 {
				return nil, syscall.EAGAIN
			}
			m := k.queue[0]
			k.queue = k.queue[1:]
			return m, nil
		},
		close: func() error { k.closed = true; return nil },
	}
}

func dial(t *testing.T, k *kernel) *Conn {
	t.Helper()
	c, err := open(k.conn())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func u16(id, v uint16) []byte { return attr(id, le.AppendUint16(nil, v)) }

func ip16(s string) []byte {
	b := make([]byte, 16)
	copy(b, netip.MustParseAddr(s).AsSlice())
	return b
}

func masked(addr, mask string) []byte {
	return nest(1, attr(1, ip16(addr)), attr(2, ip16(mask)), u8(5, 0))
}

func addr16(s string) (a [16]byte) { return [16]byte(ip16(s)) }

func TestRulesAreReadWithTheirTargets(t *testing.T) {
	ruleAttrs := [][]byte{
		nest(1, masked("192.0.2.0", "255.255.255.0"), u8(4, 1)),
		nest(2, nest(1, str(4, "pfB_Block_v4"), u8(5, 3)), attr(2, []byte{0x01, 0xbb}), attr(3, []byte{0x02, 0x00}), u8(5, 9)),
		u32(3, 1770001234), nest(4, str(1, "descr=one"), str(1, "two")), str(5, "igb0"), str(8, "mark"), str(9, "seen"),
		nest(11, u16(4, 8000), u16(5, 8010), u8(6, 0x24)),
		u32(23, 7), u32(33, 1), u8(34, 8), u8(35, 1), u8(38, 1), u8(39, 1), u8(40, 1), u8(41, 1), u8(42, 2), u8(43, 2), u8(44, 6),
		u8(47, 2), u8(48, 18), u8(51, 2), str(72, "userrules"), str(73, "wan"), u8(78, 1), u16(84, 9), u16(85, 4),
		nest(75, u16(4, 1024), u16(5, 65535), nest(7, u8(1, 6))),
	}
	k := &kernel{answer: func(cmd byte, a attrs) ([][]byte, syscall.Errno) {
		switch cmd {
		case 6:
			if a.text(1) != "some/anchor" || a.num(2) != RDR {
				return nil, syscall.EINVAL
			}
			return [][]byte{u32(3, 2), u32(4, 55)}, 0
		case 7:
			if a.text(1) != "some/anchor" || a.num(2) != RDR || a.num(4) != 55 {
				return nil, syscall.EINVAL
			}
			if a.num(3) == 0 {
				return ruleAttrs, 0
			}
			return [][]byte{u32(23, 8), u8(34, 9)}, 0
		case 21, 22:
			if a.text(8) != "some/anchor" || a.num(2) != 55 || a.num(5) != 8+a.num(4) {
				return nil, syscall.EINVAL
			}
			n := map[uint64]int{8: 2, 14: 1}[a.num(10)]
			if a.num(4) != 0 {
				n = 0
			}
			if cmd == 21 {
				return [][]byte{u32(3, uint32(n))}, 0
			}
			if a.num(10) == 14 {
				return [][]byte{nest(9, masked("198.51.100.1", "255.255.255.255"), str(2, "igb1"), u8(3, 2))}, 0
			}
			return [][]byte{nest(9, masked([]string{"10.0.0.1", "10.0.0.2"}[a.num(3)], "255.255.255.255"), str(2, ""), u8(3, 2))}, 0
		}
		return nil, syscall.EOPNOTSUPP
	}}
	rs, err := dial(t, k).Rules("some/anchor", RDR)
	if err != nil {
		t.Fatal(err)
	}
	host := func(s string) Addr { return Addr{Addr: addr16(s), Mask: addr16("255.255.255.255")} }
	want := []Rule{{
		Nr: 7, Tracker: 1770001234, Labels: []string{"descr=one", "two"}, Action: 8, Dir: 1, Quick: true, Flags: 1,
		Iface: "igb0", IfaceNot: true, ReceivedOn: "wan", ReceivedOnNot: true, Family: 2, Proto: 6,
		Src:      Endpoint{Addr: Addr{Addr: addr16("192.0.2.0"), Mask: addr16("255.255.255.0")}, Not: true},
		Dst:      Endpoint{Addr: Addr{Type: 3, Name: "pfB_Block_v4"}, PortOp: 9, Ports: PortPair{First: 443, Last: 512}},
		ICMPType: 9, ICMPCode: 4, Tag: "mark", Tagged: "seen", TaggedNot: true, TCPFlags: 2, TCPFlagOf: 18,
		NatPass: true, RouteKind: 2, State: 2, AnchorCall: "userrules",
		NAT:   Pool{Ports: PortPair{First: 1024, Last: 65535}, MapE: true},
		RDR:   Pool{Ports: PortPair{First: 8000, Last: 8010}, Opts: 0x24, Targets: []Target{{Addr: host("10.0.0.1"), Family: 2}, {Addr: host("10.0.0.2"), Family: 2}}},
		Route: Pool{Targets: []Target{{Addr: host("198.51.100.1"), Iface: "igb1", Family: 2}}},
	}, {Nr: 8, Action: 9}}
	if rs.Anchor != "some/anchor" || rs.Kind != RDR || !reflect.DeepEqual(rs.Rules, want) {
		t.Errorf("read\n%+v\nwant\n%+v", rs.Rules, want)
	}
}

func TestFieldsThatARuleDoesNotShowAreNamed(t *testing.T) {
	for name, c := range map[string]struct {
		attr  []byte
		other []uint16
	}{
		"the routing table of the packet":  {u32(13, 0xffffffff), nil},
		"another routing table":            {u32(13, 0), []uint16{13}},
		"any user":                         {nest(31, u32(1, 0), u32(2, 0), u8(3, 0)), nil},
		"a user":                           {nest(31, u32(1, 0), u32(2, 0), u8(3, 2)), []uint16{31}},
		"a group":                          {nest(32, u32(1, 5), u32(2, 0), u8(3, 2)), []uint16{32}},
		"no packet rate":                   {nest(82, u32(1, 0), u32(2, 0), u32(3, 0)), nil},
		"a packet rate":                    {nest(82, u32(1, 100), u32(2, 10), u32(3, 0)), []uint16{82}},
		"a packet rate cut off":            {attr(82, []byte{9, 0, 1}), []uint16{82}},
		"no probability":                   {u32(24, 0), nil},
		"a probability":                    {u32(24, 1<<31), []uint16{24}},
		"a limit of states":                {u32(15, 100), []uint16{15}},
		"a limit of connections":           {u32(74, 10), []uint16{74}},
		"an operating system":              {u32(12, 1), []uint16{12}},
		"a counter":                        {u32(67, 12345), nil},
		"logging":                          {u8(36, 1), nil},
		"a divert":                         {u16(62, 8000), []uint16{62}},
		"a field of a later FreeBSD":       {u8(91, 1), []uint16{91}},
		"a field of a later FreeBSD, zero": {u32(91, 0), nil},
	} {
		a, err := parse(c.attr)
		if err != nil {
			t.Fatal(err)
		}
		r, err := decodeRule(a)
		if err != nil || !slices.Equal(r.Others, c.other) {
			t.Errorf("%s: %v, %v; want %v", name, r.Others, err, c.other)
		}
	}
}

func TestAddressesOfRules(t *testing.T) {
	iface, err := decodeAddr(bytes.Join([][]byte{str(3, "igb0"), u8(5, 2), u8(6, 9)}, nil))
	if want := (Addr{Type: 2, Name: "igb0", IfaceFlags: 9}); err != nil || iface != want {
		t.Errorf("interface: %+v, %v", iface, err)
	}
	for _, c := range []struct {
		kind       uint8
		family     uint8
		addr, mask string
		want       string
	}{
		{0, inet, "192.0.2.0", "255.255.255.0", "192.0.2.0/24"},
		{0, inet, "192.0.2.128", "255.255.255.128", "192.0.2.128/25"},
		{0, inet, "0.0.0.0", "0.0.0.0", "0.0.0.0/0"},
		{0, inet, "192.0.2.1", "255.255.255.255", "192.0.2.1/32"},
		{0, inet6, "2001:db8::", "ffff:ffff::", "2001:db8::/32"},
		{0, inet, "10.0.0.1", "255.0.0.255", ""},
		{0, inet, "10.0.0.1", "0.255.0.0", ""},
		{0, inet, "10.0.0.1", "255.5.0.0", ""},
		{5, inet, "10.0.0.1", "255.255.255.255", ""},
	} {
		p, ok := Addr{Type: c.kind, Addr: addr16(c.addr), Mask: addr16(c.mask)}.Prefix(c.family)
		if ok != (c.want != "") || ok && p.String() != c.want {
			t.Errorf("type %d %s mask %s: %v, %v; want %q", c.kind, c.addr, c.mask, p, ok, c.want)
		}
	}
}

func TestRulesLoadedAgainAreNoticed(t *testing.T) {
	for _, busy := range []byte{7, 21, 22} {
		k := &kernel{answer: func(cmd byte, _ attrs) ([][]byte, syscall.Errno) {
			if cmd == busy {
				return nil, syscall.EBUSY
			}
			return map[byte][][]byte{6: {u32(3, 1), u32(4, 1)}, 7: {u8(34, 0)}, 21: {u32(3, 1)}, 22: {nest(9, masked("10.0.0.1", "255.255.255.255"))}}[cmd], 0
		}}
		if _, err := dial(t, k).Rules("", Filter); !errors.Is(err, ErrReloaded) {
			t.Errorf("command %d busy: %v", busy, err)
		}
	}

	ticket := uint32(1)
	k := &kernel{answer: func(byte, attrs) ([][]byte, syscall.Errno) { return [][]byte{u32(3, 0), u32(4, ticket)}, 0 }}
	c := dial(t, k)
	rs, err := c.Rules("", Filter)
	if err != nil {
		t.Fatal(err)
	}
	if same, err := c.Current(rs); !same || err != nil {
		t.Errorf("not loaded again: %v, %v", same, err)
	}
	ticket++
	if same, err := c.Current(rs); same || err != nil {
		t.Errorf("loaded again: %v, %v", same, err)
	}
	k.answer = func(byte, attrs) ([][]byte, syscall.Errno) { return nil, syscall.EPERM }
	if same, err := c.Current(rs); same || !errors.Is(err, syscall.EPERM) {
		t.Errorf("refused: %v, %v", same, err)
	}
}

func TestAnchors(t *testing.T) {
	names := []string{"ipsec", "openvpn"}
	k := &kernel{answer: func(cmd byte, a attrs) ([][]byte, syscall.Errno) {
		if a.text(1) != "natrules" {
			return nil, syscall.EINVAL
		}
		if cmd == 23 {
			return [][]byte{u32(2, 2)}, 0
		}
		return [][]byte{str(3, names[a.num(2)])}, 0
	}}
	if got, err := dial(t, k).Anchors("natrules"); err != nil || !slices.Equal(got, names) {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := dial(t, k).Anchors("other"); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("a path that pf refuses: %v", err)
	}
}

func TestInTable(t *testing.T) {
	for name, c := range map[string]struct {
		addr   string
		answer [][]byte
		e      syscall.Errno
		want   string
		held   bool
	}{
		"an entry of IPv4":   {"192.0.2.7", [][]byte{u8(1, 2), u8(2, 24), u8(3, 0), attr(4, ip16("192.0.2.0")), u8(5, 1)}, 0, "192.0.2.0/24", true},
		"an entry of IPv6":   {"2001:db8::7", [][]byte{u8(1, 28), u8(2, 32), u8(3, 0), attr(4, ip16("2001:db8::")), u8(5, 1)}, 0, "2001:db8::/32", true},
		"a negated entry":    {"192.0.2.7", [][]byte{u8(1, 2), u8(2, 32), u8(3, 1), attr(4, ip16("192.0.2.7")), u8(5, 1)}, 0, "192.0.2.7/32", false},
		"no entry":           {"192.0.2.7", [][]byte{u8(1, 2), u8(2, 32), u8(3, 0), attr(4, ip16("192.0.2.7")), u8(5, 0)}, 0, "invalid Prefix", false},
		"a table that is no": {"192.0.2.7", [][]byte{u8(1, 2)}, syscall.ESRCH, "invalid Prefix", false},
	} {
		k := &kernel{answer: func(cmd byte, a attrs) ([][]byte, syscall.Errno) {
			table, err1 := parse(a.get(1))
			addr, err2 := parse(a.get(2))
			if err := errors.Join(err1, err2); err != nil {
				t.Errorf("%s: the question is cut off: %v", name, err)
				return nil, syscall.EINVAL
			}
			want := netip.MustParseAddr(c.addr)
			family := uint64(inet)
			if want.Is6() {
				family = inet6
			}
			if got, ok := addr.ip(4, uint8(family)); cmd != 47 || table.text(2) != "bogons" || a.num(3) != 0x20 || !ok || got != want ||
				addr.num(1) != family || addr.num(2) != uint64(want.BitLen()) {
				return nil, syscall.EINVAL
			}
			var count uint32
			if c.held {
				count = 1
			}
			return [][]byte{u32(4, count), nest(6, c.answer...)}, c.e // the number of matches comes first
		}}
		entry, held, err := dial(t, k).InTable("bogons", netip.MustParseAddr(c.addr))
		if entry.String() != c.want || held != c.held || (c.e == 0) != (err == nil) || c.e != 0 && !errors.Is(err, c.e) {
			t.Errorf("%s: got %v, %v, %v, want %s, %v, errno %d", name, entry, held, err, c.want, c.held, c.e)
		}
	}
	for name, answer := range map[string][][]byte{
		"no address": {u8(1, 1)}, "an address cut off": {nest(6, u8(5, 1), attr(4, []byte{1, 2}))}, "attributes cut off": {attr(6, []byte{9, 0})},
	} {
		k := &kernel{answer: func(byte, attrs) ([][]byte, syscall.Errno) { return answer, 0 }}
		if _, held, err := dial(t, k).InTable("bogons", netip.MustParseAddr("192.0.2.7")); held || !errors.Is(err, errShort) {
			t.Errorf("%s: %v, %v", name, held, err)
		}
	}
}

func TestAnswersThatAreNotWhole(t *testing.T) {
	whole := message(pfctl, 1, []byte{6, 1, 0, 0}, u32(3, 0))
	for name, c := range map[string]struct {
		queue [][]byte
		want  error
	}{
		"a header cut off":        {[][]byte{whole[:10]}, errShort},
		"a message cut off":       {[][]byte{whole[:20]}, errShort},
		"a length below a header": {[][]byte{append([]byte{4, 0, 0, 0}, whole[4:]...)}, errShort},
		"no command":              {[][]byte{message(pfctl, 1)}, errShort},
		"a status without number": {[][]byte{message(2, 1)}, errShort},
		"an attribute cut off":    {[][]byte{message(pfctl, 1, []byte{6, 1, 0, 0}, []byte{9, 0, 3, 0})}, errShort},
		"an attribute's header":   {[][]byte{message(pfctl, 1, []byte{6, 1, 0, 0}, []byte{9, 0})}, errShort},
		"an attribute too small":  {[][]byte{message(pfctl, 1, []byte{6, 1, 0, 0}, []byte{3, 0, 3, 0})}, errShort},
		"no status":               {[][]byte{whole}, syscall.EAGAIN},
		"a status of an earlier":  {[][]byte{status(0, 0)}, syscall.EAGAIN},
	} {
		k := &kernel{queue: c.queue}
		conn := k.conn()
		conn.send = func([]byte) error { return nil }
		if _, err := conn.ask(pfctl, 6); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}

	k := &kernel{queue: [][]byte{{}}}
	conn := k.conn()
	conn.send = func([]byte) error { return nil }
	if _, err := conn.ask(pfctl, 6); err == nil {
		t.Error("a closed socket gave an answer")
	}

	// Several messages in one read, one of an earlier question first, and the other final status.
	k = &kernel{queue: [][]byte{slices.Concat(message(pfctl, 0, []byte{6, 1, 0, 0}, u32(3, 8)), message(pfctl, 1, []byte{6, 1, 0, 0}, u32(3, 9)), message(3, 1))}}
	conn = k.conn()
	conn.send = func([]byte) error { return nil }
	if a, err := conn.ask(pfctl, 6); err != nil || a.num(3) != 9 {
		t.Errorf("several messages in one read: %v, %v", a, err)
	}
}

func TestARuleCutOffIsRefused(t *testing.T) {
	short := []byte{9, 0, 1, 0}
	for _, body := range [][]byte{
		attr(1, short), attr(2, short), attr(4, short), attr(11, short), attr(75, short), attr(77, short),
		nest(1, attr(1, short)), nest(11, attr(7, short)),
	} {
		k := &kernel{answer: func(cmd byte, _ attrs) ([][]byte, syscall.Errno) {
			if cmd == 6 {
				return [][]byte{u32(3, 1)}, 0
			}
			return [][]byte{body}, 0
		}}
		if _, err := dial(t, k).Rules("", Filter); !errors.Is(err, errShort) {
			t.Errorf("% x: %v", body, err)
		}
	}
	for _, target := range [][]byte{attr(9, short), nest(9, attr(1, short))} {
		k := &kernel{answer: func(cmd byte, _ attrs) ([][]byte, syscall.Errno) {
			if cmd == 22 {
				return [][]byte{target}, 0
			}
			return [][]byte{u32(3, 1)}, 0
		}}
		if _, err := dial(t, k).Rules("", Filter); !errors.Is(err, errShort) {
			t.Errorf("target % x: %v", target, err)
		}
	}
}

func TestErrorsOfPfReachTheCaller(t *testing.T) {
	for _, cmd := range []byte{6, 7, 21, 22} {
		k := &kernel{answer: func(got byte, _ attrs) ([][]byte, syscall.Errno) {
			if got == cmd {
				return nil, syscall.EACCES
			}
			return [][]byte{u32(3, 1)}, 0
		}}
		if _, err := dial(t, k).Rules("", Filter); !errors.Is(err, syscall.EACCES) || errors.Is(err, ErrReloaded) {
			t.Errorf("command %d: %v", cmd, err)
		}
	}
	k := &kernel{answer: func(cmd byte, _ attrs) ([][]byte, syscall.Errno) {
		if cmd == 24 {
			return nil, syscall.EACCES
		}
		return [][]byte{u32(2, 1)}, 0
	}}
	if _, err := dial(t, k).Anchors(""); !errors.Is(err, syscall.EACCES) {
		t.Errorf("an anchor: %v", err)
	}
}

func TestPfThatIsNotLoaded(t *testing.T) {
	k := &kernel{}
	c := k.conn()
	c.send = func(m []byte) error { k.queue = append(k.queue, status(le.Uint32(m[8:]), syscall.ENOENT)); return nil }
	if _, err := open(c); !errors.Is(err, syscall.ENOENT) || !k.closed {
		t.Errorf("%v, socket closed: %v", err, k.closed)
	}
	k = &kernel{}
	c = k.conn()
	c.send = func(m []byte) error { k.queue = append(k.queue, status(le.Uint32(m[8:]), 0)); return nil }
	if _, err := open(c); err == nil || !k.closed {
		t.Errorf("no number: %v, socket closed: %v", err, k.closed)
	}
	k = &kernel{}
	c = k.conn()
	c.send = func([]byte) error { return syscall.EPIPE }
	if _, err := open(c); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("a question that cannot be sent: %v", err)
	}
}
