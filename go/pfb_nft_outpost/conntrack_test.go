//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const ctaTupleProto, ctaTupleZone = 2, 3 // linux/netfilter/nfnetlink_conntrack.h

func nested(kind uint16, parts ...[]byte) []byte {
	return attribute(kind|unix.NLA_F_NESTED, join(parts...)...)
}

// tupleOf is a direction's attributes: its addresses, its protocol's and any further ones.
func tupleOf(src, dst string, protocol []byte, more ...[]byte) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	kinds := [2]uint16{ctaIPv4Src, ctaIPv4Dst}
	if s.Is6() {
		kinds = [2]uint16{ctaIPv6Src, ctaIPv6Dst}
	}
	return join(nested(ctaTupleIP, attribute(kinds[0], s.AsSlice()...), attribute(kinds[1], d.AsSlice()...)),
		nested(ctaTupleProto, protocol), join(more...))
}

// flat is an IPv4 tuple whose nesting carries no NLA_F_NESTED.
func flat(src, dst string) []byte {
	return attribute(ctaTupleIP, join(attribute(ctaIPv4Src, netip.MustParseAddr(src).AsSlice()...), attribute(ctaIPv4Dst, netip.MustParseAddr(dst).AsSlice()...))...)
}

// ports and echoID are the protocol's attributes of a tuple: CTA_PROTO_NUM, then the ports, or an ICMP echo's id, type and code.
func ports(number byte, src, dst uint16) []byte {
	return join(attribute(1, number), attribute(2, be16(src)...), attribute(3, be16(dst)...))
}

func echoID(number byte, first uint16, kind byte) []byte {
	return join(attribute(1, number), attribute(first, be16(15389)...), attribute(first+1, kind), attribute(first+2, 0))
}

func be16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }

// entryOf is the body of the kernel's message of an entry, among the attributes the Outpost does not read.
func entryOf(family byte, orig, reply []byte, id uint32, more ...[]byte) []byte {
	return join([]byte{family, 0, 0, 0}, nested(ctaTupleOrig, orig), nested(ctaTupleReply, reply), join(more...),
		attribute(3, 0, 0, 1, 0x8e), attribute(7, be32(431999)...), nested(4, nested(1, attribute(1, 3))), attribute(ctaID, be32(id)...), attribute(11, be32(1)...))
}

var (
	tcp4o, tcp4r = tupleOf("198.51.100.7", "192.0.2.1", ports(6, 40000, 443)), tupleOf("192.0.2.1", "198.51.100.7", ports(6, 443, 40000))
	tcp6o, tcp6r = tupleOf("2001:db8:77::7", "2001:db8::1", ports(6, 40000, 443)), tupleOf("2001:db8::1", "2001:db8:77::7", ports(6, 443, 40000))
	dnatReply    = tupleOf("10.0.0.5", "198.51.100.7", ports(6, 8443, 40000)) // 192.0.2.1:443 redirected to 10.0.0.5:8443
	snatOrig     = tupleOf("10.0.0.9", "203.0.113.4", ports(17, 5000, 53))    // behind 192.0.2.1
	snatReply    = tupleOf("203.0.113.4", "192.0.2.1", ports(17, 53, 61000))
)

func four(a ...string) (out [4]netip.Addr) {
	for i, s := range a {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// entries are whole entries and what each says.
var entries = map[string]struct {
	body []byte
	want connection
}{
	"tcp over IPv4": {entryOf(2, tcp4o, tcp4r, 7), connection{2, four("198.51.100.7", "192.0.2.1", "192.0.2.1", "198.51.100.7"), tcp4o, nil, be32(7)}},
	"tcp over IPv6": {entryOf(10, tcp6o, tcp6r, 8),
		connection{10, four("2001:db8:77::7", "2001:db8::1", "2001:db8::1", "2001:db8:77::7"), tcp6o, nil, be32(8)}},
	"a redirected destination": {entryOf(2, tcp4o, dnatReply, 9), connection{2, four("198.51.100.7", "192.0.2.1", "10.0.0.5", "198.51.100.7"), tcp4o, nil, be32(9)}},
	"udp, a masqueraded source": {entryOf(2, snatOrig, snatReply, 10),
		connection{2, four("10.0.0.9", "203.0.113.4", "203.0.113.4", "192.0.2.1"), snatOrig, nil, be32(10)}},
	"icmp": {entryOf(2, tupleOf("198.51.100.7", "192.0.2.1", echoID(1, 4, 8)), tupleOf("192.0.2.1", "198.51.100.7", echoID(1, 4, 0)), 11),
		connection{2, four("198.51.100.7", "192.0.2.1", "192.0.2.1", "198.51.100.7"), tupleOf("198.51.100.7", "192.0.2.1", echoID(1, 4, 8)), nil, be32(11)}},
	"icmpv6": {entryOf(10, tupleOf("2001:db8::7", "2001:db8::1", echoID(58, 7, 128)), tupleOf("2001:db8::1", "2001:db8::7", echoID(58, 7, 129)), 12),
		connection{10, four("2001:db8::7", "2001:db8::1", "2001:db8::1", "2001:db8::7"), tupleOf("2001:db8::7", "2001:db8::1", echoID(58, 7, 128)), nil, be32(12)}},
	"a zone": {entryOf(2, tcp4o, tcp4r, 13, attribute(ctaZone, be16(7)...)),
		connection{2, four("198.51.100.7", "192.0.2.1", "192.0.2.1", "198.51.100.7"), tcp4o, be16(7), be32(13)}},
	"a zone of one direction": {entryOf(2, join(tcp4o, attribute(ctaTupleZone, be16(7)...)), tcp4r, 14),
		connection{2, four("198.51.100.7", "192.0.2.1", "192.0.2.1", "198.51.100.7"), join(tcp4o, attribute(ctaTupleZone, be16(7)...)), nil, be32(14)}},
	"two original tuples": {entryOf(2, tcp4o, tcp4r, 18, nested(ctaTupleOrig, snatOrig)), // the addresses are of the tuple that the deletion names
		connection{2, four("10.0.0.9", "203.0.113.4", "192.0.2.1", "198.51.100.7"), snatOrig, nil, be32(18)}},
	"nesting without its flag": {join([]byte{2, 0, 0, 0}, attribute(ctaTupleOrig, flat("198.51.100.7", "192.0.2.1")...),
		attribute(ctaTupleReply, flat("192.0.2.1", "198.51.100.7")...), attribute(ctaID, be32(15)...)),
		connection{2, four("198.51.100.7", "192.0.2.1", "192.0.2.1", "198.51.100.7"), flat("198.51.100.7", "192.0.2.1"), nil, be32(15)}},
	"unknown attributes": {entryOf(2, join(attribute(99, 1), tcp4o), join(tcp4r, attribute(98)), 16, attribute(200, 1, 2, 3), nested(201, tcp6o)),
		connection{2, four("198.51.100.7", "192.0.2.1", "192.0.2.1", "198.51.100.7"), join(attribute(99, 1), tcp4o), nil, be32(16)}},
	"addresses in their IPv4-mapped form": {entryOf(10, tupleOf("::ffff:198.51.100.7", "2001:db8::1", ports(6, 1, 2)), tcp6r, 17),
		connection{10, four("198.51.100.7", "2001:db8::1", "2001:db8::1", "2001:db8:77::7"), tupleOf("::ffff:198.51.100.7", "2001:db8::1", ports(6, 1, 2)), nil, be32(17)}},
}

// requestOf takes the one message of a request apart.
func requestOf(t *testing.T, b []byte) (m netlinkMessage, family byte, attrs map[uint16][]byte) {
	t.Helper()
	m, rest, ok := nextMessage(b)
	if !ok || len(rest) != 0 || len(m.body) < sizeofNfgenmsg {
		t.Errorf("% x is not one whole request", b)
		return m, 0, nil
	}
	attrs = map[uint16][]byte{}
	for kind, value := range attributes(m.body[sizeofNfgenmsg:]) {
		attrs[kind] = value
	}
	return m, m.body[0], attrs
}

// An entry's deletion names its family, original tuple, zone and id as the kernel gave them.
func TestAnEntryIsReadAndItsDeletionNamesIt(t *testing.T) {
	for name, c := range entries {
		got := readConnection(c.body)
		if !reflect.DeepEqual(got, c.want) || !got.whole() {
			t.Errorf("%s: got %+v (whole: %v), want %+v", name, got, got.whole(), c.want)
			continue
		}
		m, family, attrs := requestOf(t, got.deletion())
		want := map[uint16][]byte{ctaTupleOrig: c.want.tuple, ctaID: c.want.id}
		if c.want.zone != nil {
			want[ctaZone] = c.want.zone
		}
		if m.kind != unix.NFNL_SUBSYS_CTNETLINK<<8|ctMsgDelete || m.flags != unix.NLM_F_REQUEST|unix.NLM_F_ACK || family != c.want.family || !reflect.DeepEqual(attrs, want) {
			t.Errorf("%s: the deletion is kind %#x, flags %#x, family %d, %x; want %x", name, m.kind, m.flags, family, attrs, want)
		}
	}
}

// An entry that does not show its four addresses and its id is not whole: without its tuple a deletion would empty the table.
func TestAnEntryThatMissesAPartIsNotWhole(t *testing.T) {
	head, id := []byte{2, 0, 0, 0}, attribute(ctaID, be32(7)...)
	orig, reply := nested(ctaTupleOrig, tcp4o), nested(ctaTupleReply, tcp4r)
	if !readConnection(join(head, orig, reply, id)).whole() {
		t.Error("the entry with every part is not whole")
	}
	for name, b := range map[string][]byte{
		"nothing":                       nil,
		"a cut family":                  head[:3],
		"a family alone":                head,
		"no original tuple":             join(head, reply, id),
		"no reply tuple":                join(head, orig, id),
		"no id":                         join(head, orig, reply),
		"a short id":                    join(head, orig, reply, attribute(ctaID, 0, 7)),
		"an empty tuple":                join(head, nested(ctaTupleOrig), reply, id),
		"a tuple without addresses":     join(head, nested(ctaTupleOrig, ports(6, 1, 2)), reply, id),
		"a second tuple, empty":         join(head, orig, nested(ctaTupleOrig), reply, id), // the deletion would name the second
		"one address":                   join(head, nested(ctaTupleOrig, nested(ctaTupleIP, attribute(ctaIPv4Src, 192, 0, 2, 1))), reply, id),
		"a short address":               join(head, nested(ctaTupleOrig, nested(ctaTupleIP, attribute(ctaIPv4Src, 192, 0, 2), attribute(ctaIPv4Dst, 192, 0, 2, 1))), reply, id),
		"an attribute longer than left": join(head, orig, reply, id[:6]),
		"an attribute of length zero":   join(head, orig, reply, make([]byte, 4), id),
	} {
		if c := readConnection(b); c.whole() {
			t.Errorf("%s: %+v is whole", name, c)
		}
	}
}

// Whatever comes, an entry is read without a panic, and a whole one makes a deletion with a tuple and an id.
func FuzzReadConnection(f *testing.F) {
	for _, c := range entries {
		f.Add(c.body)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c := readConnection(b)
		if !c.whole() {
			return
		}
		_, family, attrs := requestOf(t, c.deletion())
		if family != b[0] || len(attrs[ctaTupleOrig]) == 0 || len(attrs[ctaID]) != 4 {
			t.Errorf("% x makes the deletion % x", b, c.deletion())
		}
	})
}

// fakeKernel is a connection tracking table: a dump answers table, and a deletion is answered by refuse (nil: 0, deleted).
type fakeKernel struct {
	t       *testing.T
	mu      sync.Mutex
	table   [][]byte
	openErr error
	opened  int
	sockets []*fakeGroup
	dumps   int
	deleted [][]byte
	// dump, when set, answers the nth dump, from 1, in place of the table. It gets the request's number.
	dump   func(n int, seq uint32) []datagram
	refuse func(body []byte) unix.Errno
	silent uint16        // requests of this kind (ctMsgGet, ctMsgDelete) are not answered...
	asked  chan struct{} // ...but told here
}

// answerTo is the kernel's message in answer to the request seq.
func answerTo(seq uint32, kind, flags uint16, body []byte) []byte {
	b := message(kind, body)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return b
}

const entryKind = unix.NFNL_SUBSYS_CTNETLINK<<8 | ctMsgNew

func dumped(seq uint32, bodies ...[]byte) []byte {
	var b []byte
	for _, body := range bodies {
		b = append(b, answerTo(seq, entryKind, unix.NLM_F_MULTI, body)...)
	}
	return b
}

func doneWith(seq uint32, flags uint16, errno unix.Errno) []byte {
	return answerTo(seq, unix.NLMSG_DONE, unix.NLM_F_MULTI|flags, binary.NativeEndian.AppendUint32(nil, uint32(-int32(errno))))
}

func errorOf(seq uint32, errno unix.Errno) []byte {
	return answerTo(seq, unix.NLMSG_ERROR, 0, binary.NativeEndian.AppendUint32(nil, uint32(-int32(errno))))
}

type kernelSocket struct {
	*fakeGroup
	k *fakeKernel
}

func (k *fakeKernel) open() (netfilter, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.opened++
	if k.openErr != nil {
		return nil, k.openErr
	}
	k.sockets = append(k.sockets, &fakeGroup{in: make(chan datagram, 100), closed: make(chan struct{})})
	return kernelSocket{k.sockets[len(k.sockets)-1], k}, nil
}

func (s kernelSocket) Write(b []byte) (int, error) {
	k := s.k
	k.mu.Lock()
	defer k.mu.Unlock()
	m, family, attrs := requestOf(k.t, b)
	say := func(b []byte) { s.in <- datagram{b: b} }
	kind := m.kind - unix.NFNL_SUBSYS_CTNETLINK<<8
	if k.silent != 0 && kind == k.silent {
		k.silent = 0
		if kind == ctMsgDelete {
			k.deleted = append(k.deleted, nil)
		}
		close(k.asked)
		return len(b), nil
	}
	switch kind {
	case ctMsgGet:
		if m.flags != unix.NLM_F_REQUEST|unix.NLM_F_DUMP || family != unix.AF_UNSPEC || len(attrs) != 0 {
			k.t.Errorf("the request % x is not a dump of both families", b)
		}
		k.dumps++
		if k.dump != nil {
			for _, d := range k.dump(k.dumps, m.seq) {
				s.in <- d
			}
			return len(b), nil
		}
		for half := range slices.Chunk(k.table, 3) {
			say(dumped(m.seq, half...))
		}
		say(doneWith(m.seq, 0, 0))
	case ctMsgDelete:
		if len(attrs[ctaTupleOrig]) == 0 || len(attrs[ctaID]) != 4 {
			k.t.Errorf("the deletion % x names no tuple or no id: the kernel could empty its table", b)
		}
		for _, body := range k.table {
			c := readConnection(body)
			if c.family == family && bytes.Equal(c.tuple, attrs[ctaTupleOrig]) && bytes.Equal(c.zone, attrs[ctaZone]) && bytes.Equal(c.id, attrs[ctaID]) {
				k.deleted = append(k.deleted, body)
				errno := unix.Errno(0)
				if k.refuse != nil {
					errno = k.refuse(body)
				}
				say(errorOf(m.seq, errno))
				return len(b), nil
			}
		}
		k.t.Errorf("the deletion % x is of no entry of the table", b)
		say(errorOf(m.seq, unix.ENOENT))
	default:
		k.t.Errorf("a request of kind %#x, which is neither a dump nor a deletion", m.kind)
	}
	return len(b), nil
}

// killRig is a server whose connection tracking table is k.
func killRig(t *testing.T, table ...[]byte) (dial func() *net.UnixConn, k *fakeKernel) {
	t.Helper()
	s, _ := newTestServer(t, t.TempDir())
	k = &fakeKernel{t: t, table: table, asked: make(chan struct{})}
	s.flows = k.open
	return listening(t, s), k
}

func kill(t *testing.T, dial func() *net.UnixConn, list string) error {
	t.Helper()
	return ask(t, dial, []string{"kill"}, []byte(list))
}

// deletedAre fails unless exactly the entries want, in the table's order, were asked to be deleted, and every socket is closed: the
// kill has ended.
func (k *fakeKernel) deletedAre(want ...[]byte) {
	k.t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if !slices.EqualFunc(k.deleted, want, bytes.Equal) {
		k.t.Errorf("deleted %x, want %x", k.deleted, want)
	}
	for i, s := range k.sockets {
		select {
		case <-s.closed:
		default:
			k.t.Errorf("socket %d of %d is left open", i+1, len(k.sockets))
		}
	}
}

// A listed address ends the entries that have it in any of their four places, and no other.
func TestAKillEndsTheConnectionsOfTheListedAddresses(t *testing.T) {
	v4, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(10, tcp6o, tcp6r, 2)
	dnat, snat := entryOf(2, tcp4o, dnatReply, 3), entryOf(2, snatOrig, snatReply, 4)
	zoned := entryOf(2, tcp4o, tcp4r, 5, attribute(ctaZone, be16(7)...))
	other := entryOf(2, tupleOf("192.0.2.50", "192.0.2.51", ports(6, 1, 2)), tupleOf("192.0.2.51", "192.0.2.50", ports(6, 2, 1)), 6)
	for _, c := range []struct {
		name, list string
		want       [][]byte
	}{
		{"an original source, or a reply destination", "198.51.100.7\n", [][]byte{v4, dnat, zoned}},
		{"an original destination", "203.0.113.4\n", [][]byte{snat}},
		{"a reply source alone", "10.0.0.5\n", [][]byte{dnat}},
		{"an original source alone", "10.0.0.9\n", [][]byte{snat}},
		{"a reply destination alone, among others", "192.0.2.1\n", [][]byte{v4, dnat, snat, zoned}},
		{"an IPv6 address", "2001:db8:77::7\n", [][]byte{v6}},
		{"another spelling of it", "2001:DB8:77:0::7\n", [][]byte{v6}},
		{"an address in its IPv4-mapped form", "::ffff:203.0.113.4\n", [][]byte{snat}},
		{"several, one twice, the last line without its end", "203.0.113.4\n2001:db8:77::7\n203.0.113.4", [][]byte{v6, snat}},
		{"an address without connections", "203.0.113.99\n", nil},
	} {
		dial, k := killRig(t, v4, v6, dnat, snat, zoned, other)
		if err := kill(t, dial, c.list); err != nil {
			t.Errorf("%s: kill = %v", c.name, err)
		}
		t.Log(c.name)
		k.deletedAre(c.want...)
		if k.dumps != 1 {
			t.Errorf("%s: the table was read %d times, want once for the whole list", c.name, k.dumps)
		}
	}
}

// Every line is checked before the kernel is asked anything: one bad line among good ones ends nothing.
func TestABadKillRequestEndsNothing(t *testing.T) {
	dial, k := killRig(t, entryOf(2, tcp4o, tcp4r, 1))
	for _, bad := range []string{"192.0.2.0/24", "", "example.org", "fe80::1%eth0", " 192.0.2.1", "192.0.2.1 ", "+192.0.2.1", "192.0.2.1\r", "192.0.2.1-192.0.2.9", "198.51.100.07"} {
		if err := kill(t, dial, "198.51.100.7\n"+bad+"\n2001:db8::1\n"); err == nil || !strings.HasPrefix(err.Error(), "refused: ") || !strings.Contains(err.Error(), quote(bad)) {
			t.Errorf("kill with the line %q = %v; want it refused by name", bad, err)
		}
	}
	if err := ask(t, dial, []string{"kill"}, nil); err == nil || !strings.HasPrefix(err.Error(), "refused: the kill operation takes 1 arguments and 1 descriptors") {
		t.Errorf("kill without a list = %v; want it refused", err)
	}
	if err := ask(t, dial, []string{"kill", "v4"}, []byte("198.51.100.7\n")); err == nil || !strings.HasPrefix(err.Error(), "refused: the kill operation takes 1 arguments and 1 descriptors") {
		t.Errorf("kill of a family = %v; want it refused", err)
	}
	for _, size := range []string{"4", "-1", "x"} { // with no descriptor, whatever the size
		ctrl, err := link.Start(dial(), link.Job{Name: link.Tables, Args: []string{"kill", size}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a, err := readAnswer(ctrl); err != nil || !strings.HasPrefix(a.Err, "refused: the kill operation takes 1 arguments and 1 descriptors") {
			t.Errorf("kill of %s bytes without a descriptor = %+v, %v; want it refused", size, a, err)
		}
		_ = ctrl.Close()
	}
	if err := kill(t, dial, ""); err != nil {
		t.Errorf("kill of an empty list = %v", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.opened != 0 {
		t.Errorf("the kernel was asked %d times, want never", k.opened)
	}
}

// A list that ends short of its size, and a size that is no byte count, are refused.
func TestAKillWhoseListIsNotItsSizeIsRefused(t *testing.T) {
	dial, k := killRig(t, entryOf(2, tcp4o, tcp4r, 1))
	for _, size := range []string{"14", "-1", "013", "x", "999999999999"} { // the list has 13 bytes
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		list, mine := os.NewFile(uintptr(fds[0]), "list"), os.NewFile(uintptr(fds[1]), "list")
		if _, err := mine.Write([]byte("198.51.100.7\n")); err != nil {
			t.Fatal(err)
		}
		_ = mine.Close()
		ctrl, err := link.Start(dial(), link.Job{Name: link.Tables, Args: []string{"kill", size}}, []*os.File{list})
		_ = list.Close()
		if err != nil {
			t.Fatal(err)
		}
		if a, err := readAnswer(ctrl); err != nil || !strings.HasPrefix(a.Err, "refused: the list") {
			t.Errorf("kill of 13 bytes declared as %s = %+v, %v; want it refused", size, a, err)
		}
		_ = ctrl.Close()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.opened != 0 {
		t.Errorf("the kernel was asked %d times, want never", k.opened)
	}
}

// A dump the kernel calls inconsistent, one its buffer ran over in, and one that does not read whole are read again on a new socket. Only a complete
// one ends connections, each once.
func TestAnIncompleteDumpIsReadAgain(t *testing.T) {
	v4, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(10, tcp6o, tcp6r, 2)
	noID := join([]byte{2, 0, 0, 0}, nested(ctaTupleOrig, tcp4o), nested(ctaTupleReply, tcp4r))
	incomplete := map[string]func(seq uint32) []datagram{
		"an interrupted entry": func(seq uint32) []datagram {
			return []datagram{{b: join(dumped(seq, v4), answerTo(seq, entryKind, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, v6))}, {b: doneWith(seq, 0, 0)}}
		},
		"an interrupted end": func(seq uint32) []datagram {
			return []datagram{{b: dumped(seq, v4)}, {b: doneWith(seq, unix.NLM_F_DUMP_INTR, 0)}}
		},
		"a full buffer": func(seq uint32) []datagram {
			return []datagram{{b: dumped(seq, v4)}, {err: unix.ENOBUFS}, {b: doneWith(seq, 0, 0)}}
		},
		"an end without its error number": func(seq uint32) []datagram {
			return []datagram{{b: dumped(seq, v4)}, {b: answerTo(seq, unix.NLMSG_DONE, unix.NLM_F_MULTI, nil)}}
		},
		"an entry without its id": func(seq uint32) []datagram {
			return []datagram{{b: dumped(seq, v4, noID)}, {b: doneWith(seq, 0, 0)}}
		},
		"a cut message": func(seq uint32) []datagram {
			return []datagram{{b: dumped(seq, v4, v6)[:200]}, {b: doneWith(seq, 0, 0)}}
		},
	}
	for name, answer := range incomplete {
		t.Log(name)
		dial, k := killRig(t, v4, v6)
		k.dump = func(n int, seq uint32) []datagram {
			if n < 3 {
				return answer(seq)
			}
			return []datagram{{b: dumped(seq, v4, v6)}, {b: doneWith(seq, 0, 0)}}
		}
		if err := kill(t, dial, "198.51.100.7\n2001:db8:77::7\n"); err != nil {
			t.Errorf("%s: kill = %v; want the last try's dump used", name, err)
		}
		k.deletedAre(v4, v6)

		dial, k = killRig(t, v4, v6)
		k.dump = func(_ int, seq uint32) []datagram { return answer(seq) }
		if err := kill(t, dial, "198.51.100.7\n"); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("%s each time: kill = %v; want it to say the table's read was incomplete", name, err)
		}
		k.deletedAre()
		k.mu.Lock()
		if k.dumps != 3 {
			t.Errorf("%s each time: %d dumps, want 3", name, k.dumps)
		}
		k.mu.Unlock()
	}
}

// A datagram cut at any length ends nothing: the dump is incomplete, also when the cut hides a message's header.
func TestADatagramCutAnywhereEndsNothing(t *testing.T) {
	whole := func(seq uint32) []byte { return dumped(seq, entryOf(2, tcp4o, tcp4r, 1)) }
	listed := map[netip.Addr]bool{netip.MustParseAddr("198.51.100.7"): true}
	for n := 1; n < len(whole(0)); n++ {
		k := &fakeKernel{t: t}
		k.dump = func(_ int, seq uint32) []datagram {
			return []datagram{{b: whole(seq)[:n]}, {b: doneWith(seq, 0, 0)}}
		}
		if _, err := endConnections(t.Context(), k.open, listed); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("cut after %d bytes: %v; want the dump incomplete", n, err)
		}
		k.deletedAre()
	}
}

// A dump the kernel refuses is the answer, with its reason, and is not tried again.
func TestARefusedDumpIsTheAnswer(t *testing.T) {
	v4 := entryOf(2, tcp4o, tcp4r, 1)
	for name, answer := range map[string]func(seq uint32) []datagram{
		"at once": func(seq uint32) []datagram { return []datagram{{b: errorOf(seq, unix.EPERM)}} },
		"at its end": func(seq uint32) []datagram {
			return []datagram{{b: dumped(seq, v4)}, {b: doneWith(seq, 0, unix.EPERM)}}
		},
		"by the read": func(seq uint32) []datagram { return []datagram{{b: dumped(seq, v4)}, {err: unix.EPERM}} },
	} {
		dial, k := killRig(t, v4)
		k.dump = func(_ int, seq uint32) []datagram { return answer(seq) }
		if err := kill(t, dial, "198.51.100.7\n"); err == nil || !strings.Contains(err.Error(), unix.EPERM.Error()) {
			t.Errorf("a dump refused %s: kill = %v; want the kernel's reason", name, err)
		}
		k.deletedAre()
		k.mu.Lock()
		if k.dumps != 1 {
			t.Errorf("a dump refused %s was sent %d times, want once", name, k.dumps)
		}
		k.mu.Unlock()
	}
	dial, k := killRig(t, v4)
	k.openErr = errors.New("no netlink")
	if err := kill(t, dial, "198.51.100.7\n"); err == nil || !strings.Contains(err.Error(), "no netlink") {
		t.Errorf("kill without a socket = %v; want the reason", err)
	}
}

// An entry that is gone by its deletion is no error. One the kernel does not delete is, and the others are deleted all the same.
func TestAFailedDeletionDoesNotStopTheOthers(t *testing.T) {
	v4, dnat, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(2, tcp4o, dnatReply, 2), entryOf(10, tcp6o, tcp6r, 3)
	const list = "198.51.100.7\n2001:db8:77::7\n"
	for _, c := range []struct {
		v4, dnat unix.Errno // the kernel's answers
		want     []string   // what the error says; none: no error
	}{{unix.ENOENT, 0, nil}, {unix.EPERM, 0, []string{"1 of 3", unix.EPERM.Error()}}, {unix.EPERM, unix.EBUSY, []string{"2 of 3", unix.EPERM.Error()}}} {
		t.Logf("deletions answered with %v and %v", c.v4, c.dnat)
		dial, k := killRig(t, v4, dnat, v6)
		k.refuse = func(body []byte) unix.Errno {
			switch {
			case bytes.Equal(body, v4):
				return c.v4
			case bytes.Equal(body, dnat):
				return c.dnat
			}
			return 0
		}
		err := kill(t, dial, list)
		if (err != nil) != (c.want != nil) {
			t.Errorf("kill = %v; want it to say %q", err, c.want)
		}
		for _, part := range c.want {
			if err != nil && !strings.Contains(err.Error(), part) {
				t.Errorf("kill = %v; want it to say %q", err, part)
			}
		}
		k.deletedAre(v4, dnat, v6)
	}
}

// Another process's messages, and answers to another request, neither end connections nor end the dump.
func TestOnlyTheKernelsAnswersToTheRequestCount(t *testing.T) {
	v4, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(10, tcp6o, tcp6r, 2)
	dial, k := killRig(t, v4, v6)
	k.dump = func(_ int, seq uint32) []datagram {
		return []datagram{{b: join(dumped(seq, v6), doneWith(seq, 0, 0)), foreign: true}, {b: errorOf(seq, unix.EPERM), foreign: true},
			{b: join(dumped(seq+1, v6), doneWith(seq+1, 0, 0))}, {b: join(dumped(seq, v4), doneWith(seq, 0, 0))}}
	}
	if err := kill(t, dial, "198.51.100.7\n2001:db8:77::7\n"); err != nil {
		t.Errorf("kill = %v", err)
	}
	k.deletedAre(v4)
}

// A kill whose time ends between two deletions fails: the connections left are not answered as ended.
func TestAKillCutShortIsNoSuccess(t *testing.T) {
	v4, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(10, tcp6o, tcp6r, 2)
	k := &fakeKernel{t: t, table: [][]byte{v4, v6}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k.refuse = func([]byte) unix.Errno { cancel(); return 0 }
	_, err := endConnections(ctx, k.open, map[netip.Addr]bool{netip.MustParseAddr("198.51.100.7"): true, netip.MustParseAddr("2001:db8:77::7"): true})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("the kill = %v, want it to say that its time ended", err)
	}
	k.deletedAre(v4)
}

// Core hanging up ends a kill that waits for the kernel, in the dump and in the deletions: nothing more is deleted, and the next
// request runs.
func TestAHangUpEndsAKill(t *testing.T) {
	v4, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(10, tcp6o, tcp6r, 2)
	for silent, want := range map[uint16][][]byte{ctMsgGet: nil, ctMsgDelete: {nil}} { // the deletion not answered
		t.Logf("a request of kind %d is not answered", silent)
		dial, k := killRig(t, v4, v6)
		k.silent = silent
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c, gone := dial(), make(chan error, 1)
		go func() {
			_, err := link.AskTables(ctx, c, []string{"kill"}, []byte("198.51.100.7\n2001:db8:77::7\n"))
			gone <- err
		}()
		await(t, k.asked, gone, "it asked the kernel")
		cancel() // Core gives up: AskTables closes the control channel
		take(t, gone, "the end of Core's wait")
		if _, err := askFor(t, dial, []string{"counts"}, nil); err != nil { // queued behind the abandoned kill
			t.Fatalf("counts = %v", err)
		}
		k.deletedAre(want...)
	}
}
