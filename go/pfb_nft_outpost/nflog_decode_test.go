//go:build linux

package main

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

var (
	src4, dst4 = netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.1")
	src6, dst6 = netip.MustParseAddr("2001:db8:77::7"), netip.MustParseAddr("2001:db8::1")
)

func join(parts ...[]byte) []byte { return slices.Concat(parts...) }

// ip4 is an IPv4 header: fragment holds the flags and the offset in 8 bytes, options whole 4-byte words.
func ip4(protocol byte, fragment uint16, options ...byte) []byte {
	b := []byte{0x45 + byte(len(options)/4), 0, 0, 60, 0, 1, byte(fragment >> 8), byte(fragment), 64, protocol, 0, 0}
	return join(b, src4.AsSlice(), dst4.AsSlice(), options)
}

func ip6(next byte) []byte {
	return join([]byte{0x60, 0, 0, 0, 0, 40, next, 64}, src6.AsSlice(), dst6.AsSlice())
}

// fragment6 is an IPv6 fragment header of the fragment at offset, in 8 bytes.
func fragment6(next byte, offset uint16) []byte {
	return join([]byte{next, 0}, binary.BigEndian.AppendUint16(nil, offset<<3|1), []byte{0, 0, 0, 9})
}

// tcp is a TCP header from port 40000 to 443.
func tcp(flags byte) []byte {
	return []byte{0x9c, 0x40, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0}
}

var (
	udp      = []byte{0x9c, 0x40, 1, 0xbb, 0, 8, 0, 0}
	echo     = []byte{8, 0, 0, 0, 0x3c, 0x1d, 0, 1} // id 15389
	testPort = &firewall.Ports{Source: 40000, Destination: 443}
)

// packets are whole packets and what each shows. upper is where the header after the IP headers starts.
var packets = map[string]struct {
	packet []byte
	number uint8
	name   string
	ports  *firewall.Ports
	flags  string
	detail []string
	upper  int
}{
	"tcp, syn":             {join(ip4(6, 0x4000), tcp(0x02)), 6, "tcp", testPort, "S", nil, 20},
	"tcp, syn and ack":     {join(ip4(6, 0x4000), tcp(0x12)), 6, "tcp", testPort, "SA", nil, 20},
	"tcp, every flag":      {join(ip4(6, 0x4000), tcp(0xff)), 6, "tcp", testPort, "FSRPAUEC", nil, 20},
	"tcp, no flag":         {join(ip4(6, 0x4000), tcp(0)), 6, "tcp", testPort, "", nil, 20},
	"tcp after options":    {join(ip4(6, 0, 7, 7, 4, 0, 0, 0, 0, 0), tcp(0x02)), 6, "tcp", testPort, "S", nil, 28},
	"udp":                  {join(ip4(17, 0), udp), 17, "udp", testPort, "", nil, 20},
	"sctp":                 {join(ip4(132, 0), udp), 132, "sctp", testPort, "", nil, 20},
	"udp-lite":             {join(ip4(136, 0), udp), 136, "udplite", testPort, "", nil, 20},
	"a first fragment":     {join(ip4(17, 0x2000), udp), 17, "udp", testPort, "", nil, 20},
	"a later fragment":     {join(ip4(17, 0x2001), udp), 17, "udp", nil, "", nil, 20},
	"the last fragment":    {join(ip4(6, 0x00b9), tcp(0x02)), 6, "tcp", nil, "", nil, 20},
	"icmp, echo request":   {join(ip4(1, 0), echo), 1, "icmp", nil, "", []string{"request", "15389"}, 20},
	"icmp, echo reply":     {join(ip4(1, 0), []byte{0, 0, 0, 0, 0, 7, 0, 1}), 1, "icmp", nil, "", []string{"reply", "7"}, 20},
	"icmp, unreachable":    {join(ip4(1, 0), []byte{3, 1, 0, 0, 0, 0, 0, 0}), 1, "icmp", nil, "", []string{"type3", "code1"}, 20},
	"icmp, later fragment": {join(ip4(1, 1), echo), 1, "icmp", nil, "", nil, 20},
	"esp":                  {join(ip4(50, 0), udp), 50, "esp", nil, "", nil, 20},
	"a nameless protocol":  {join(ip4(253, 0), udp), 253, "253", nil, "", nil, 20},

	"ipv6 tcp":            {join(ip6(6), tcp(0x02)), 6, "tcp", testPort, "S", nil, 40},
	"ipv6 udp":            {join(ip6(17), udp), 17, "udp", testPort, "", nil, 40},
	"ipv6 echo request":   {join(ip6(58), []byte{128, 0, 0, 0, 0, 7, 0, 1}), 58, "icmpv6", nil, "", []string{"request", "7"}, 40},
	"ipv6 echo reply":     {join(ip6(58), []byte{129, 0, 0, 0, 0, 7, 0, 1}), 58, "icmpv6", nil, "", []string{"reply", "7"}, 40},
	"ipv6 solicitation":   {join(ip6(58), []byte{135, 0, 0, 0, 0, 0, 0, 0}), 58, "icmpv6", nil, "", []string{"type135", "code0"}, 40},
	"ipv6 first fragment": {join(ip6(44), fragment6(17, 0), udp), 17, "udp", testPort, "", nil, 48},
	"ipv6 later fragment": {join(ip6(44), fragment6(17, 185), udp), 17, "udp", nil, "", nil, 48},
	"ipv6 no next header": {join(ip6(59), udp), 59, "ipv6-nonxt", nil, "", nil, 40},
	"ipv6 extension headers": {join(ip6(0), []byte{43, 1}, make([]byte, 14), []byte{60, 0}, make([]byte, 6), []byte{51, 0}, make([]byte, 6),
		[]byte{6, 1}, make([]byte, 10), tcp(0x02)), 6, "tcp", testPort, "S", nil, 84},
}

func TestReadPacket(t *testing.T) {
	for name, p := range packets {
		want := firewall.Event{Source: src4, Destination: dst4, Protocol: firewall.Protocol{Number: p.number, Name: p.name},
			Ports: p.ports, TCPFlags: p.flags, Detail: p.detail}
		if strings.HasPrefix(name, "ipv6") {
			want.Source, want.Destination = src6, dst6
		}
		var got firewall.Event
		readPacket(&got, p.packet)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}

		// Cut anywhere, it shows what is whole and nothing else.
		for n := range p.packet {
			var cut firewall.Event
			readPacket(&cut, slices.Clip(slices.Clone(p.packet[:n])))
			header := 20
			if want.Source.Is6() {
				header = 40
			}
			if n < header {
				if !reflect.DeepEqual(cut, firewall.Event{}) {
					t.Errorf("%s: its first %d bytes show %+v, want nothing", name, n, cut)
				}
				continue
			}
			if cut.Source != want.Source || cut.Destination != want.Destination || cut.Protocol.Name == "" {
				t.Errorf("%s: its first %d bytes show %+v, want the addresses and a protocol", name, n, cut)
			}
			if n >= p.upper && cut.Protocol != want.Protocol {
				t.Errorf("%s: its first %d bytes show the protocol %v, want %v", name, n, cut.Protocol, want.Protocol)
			}
			if shown := cut.Ports != nil; shown != (want.Ports != nil && n >= p.upper+4) || shown && *cut.Ports != *want.Ports {
				t.Errorf("%s: its first %d bytes show the ports %v", name, n, cut.Ports)
			}
			if shown := cut.TCPFlags != ""; shown != (want.TCPFlags != "" && n >= p.upper+14) || shown && cut.TCPFlags != want.TCPFlags {
				t.Errorf("%s: its first %d bytes show the flags %q", name, n, cut.TCPFlags)
			}
			whole := 0 // the detail's words that the bytes hold
			if want.Detail != nil && n >= p.upper+2 {
				if whole = 1; n >= p.upper+6 || strings.HasPrefix(want.Detail[0], "type") {
					whole = 2
				}
			}
			if !slices.Equal(cut.Detail, want.Detail[:whole]) {
				t.Errorf("%s: its first %d bytes show the detail %q, want %q", name, n, cut.Detail, want.Detail[:whole])
			}
		}
	}
}

func TestReadPacketOfAMalformedOne(t *testing.T) {
	headerLength := func(words byte) []byte {
		b := join(ip4(6, 0), tcp(0x02))
		b[0] = 0x40 | words
		return b
	}
	for name, p := range map[string]struct {
		packet    []byte
		addressed bool
		protocol  uint8
	}{
		"of no version":                        {append([]byte{0}, make([]byte, 59)...), false, 0},
		"of another version":                   {append([]byte{0x50}, make([]byte, 59)...), false, 0},
		"an IPv4 header shorter than its own":  {headerLength(4), true, 6},
		"an IPv4 header longer than the bytes": {headerLength(15), true, 6},
		"an extension header of 7 bytes":       {join(ip6(60), []byte{6, 0, 0, 0, 0, 0, 0}), true, 60},
		"an extension header past the bytes":   {join(ip6(0), []byte{6, 255, 0, 0, 0, 0, 0, 0}, tcp(0x02)), true, 6},
	} {
		var e firewall.Event
		readPacket(&e, p.packet)
		if e.Source.IsValid() != p.addressed || e.Protocol.Number != p.protocol || e.Ports != nil || e.TCPFlags != "" {
			t.Errorf("%s: %+v; want addresses: %v, protocol %d, and no ports or flags", name, e, p.addressed, p.protocol)
		}
	}
}

func TestRuleEvent(t *testing.T) {
	for _, action := range []firewall.Action{firewall.Block, firewall.Permit, firewall.Match} {
		for _, side := range []firewall.Side{firewall.Source, firewall.Destination} {
			e, err := ruleEvent("pfB " + string(action) + " pfB_Abuse_v4 " + string(side) + " 1770001234")
			if want := (firewall.Event{Action: action, Rule: firewall.Rule{ID: "1770001234", List: "pfB_Abuse_v4", Side: side}}); err != nil || !reflect.DeepEqual(e, want) {
				t.Errorf("%s, %s: %+v, %v; want %+v", action, side, e, err, want)
			}
		}
	}
}

// attribute is a netlink attribute with its padding.
func attribute(kind uint16, value ...byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(value)))
	b = append(binary.NativeEndian.AppendUint16(b, kind), value...)
	return append(b, make([]byte, (4-len(b)%4)%4)...)
}

func be32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func kernelTime(sec, usec uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, sec), usec)
}

func TestReadLogged(t *testing.T) {
	prefix := attribute(nfulaPrefix, []byte("pfB block\x00")...)
	whole := join(attribute(1, 8, 0, 1, 0), prefix, attribute(nfulaTimestamp, kernelTime(1770001234, 250000)...), attribute(nfulaIfindexIndev, be32(2)...),
		attribute(nfulaIfindexOutdev, be32(3)...), attribute(nfulaPayload, 1, 2, 3), attribute(nfulaSeq, be32(9)...))
	want := logged{prefix: "pfB block", in: 2, out: 3, when: time.Unix(1770001234, 250000000).UTC(), seq: 9, numbered: true, packet: []byte{1, 2, 3}}
	if got := readLogged(whole); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	for name, c := range map[string]struct {
		b    []byte
		want logged
	}{
		"nothing":                          {nil, logged{}},
		"a length under its header's":      {join(prefix, []byte{3, 0, 10, 0}, prefix), logged{prefix: "pfB block"}},
		"a length of zero":                 {join(prefix, make([]byte, 8)), logged{prefix: "pfB block"}},
		"a length past the end":            {join(prefix, binary.NativeEndian.AppendUint16(nil, 200), []byte{9, 0, 1, 2}), logged{prefix: "pfB block"}},
		"short values":                     {join(attribute(nfulaTimestamp, 1, 2), attribute(nfulaIfindexIndev, 1), attribute(nfulaIfindexOutdev), attribute(nfulaSeq, 1, 2, 3)), logged{}},
		"a time of zero":                   {attribute(nfulaTimestamp, kernelTime(0, 0)...), logged{}},
		"a prefix without an end":          {attribute(nfulaPrefix, 'p', 'f'), logged{prefix: "pf"}},
		"a last attribute without padding": {attribute(nfulaPayload, 7)[:5], logged{packet: []byte{7}}},
	} {
		if got := readLogged(c.b); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}

// Whatever a stranger sends, the packet is read without a panic, and an event it makes is one Core takes.
func FuzzReadPacket(f *testing.F) {
	for _, p := range packets {
		f.Add(p.packet)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		e := firewall.Event{Time: time.Unix(1770001234, 0).UTC(), Rule: firewall.Rule{ID: "1", List: "pfB_A_v4", Side: firewall.Source},
			Action: firewall.Block, Interface: "eth0", Direction: firewall.In}
		readPacket(&e, b)
		if err := e.Check(); e.Source.IsValid() && err != nil {
			t.Errorf("% x makes an event Core refuses: %v", b, err)
		}
	})
}
