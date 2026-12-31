package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
)

// Fuzz targets for the queries, replies and streams that the gateway reads by itself (see fuzz_test.go).

// asResponse is wire with QR set.
func asResponse(wire []byte) []byte {
	out := bytes.Clone(wire)
	out[2] |= 0x80
	return out
}

// Unbound's UDP reply counts for a query when it is a response under its id, about its question as another reader sees it, or it has no
// question that can be read. A query's own question always does.
func FuzzUDPReplyFor(f *testing.F) {
	query := ddrQuery(f, 7, "www.Example.com.", dnsmessage.TypeA, 1232)
	f.Add(query, asResponse(ddrQuery(f, 7, "WWW.example.com.", dnsmessage.TypeA, 0)))
	f.Add(query, asResponse(ddrQuery(f, 7, "www.example.org.", dnsmessage.TypeA, 0)))
	f.Add([]byte("\x00\x07\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01"), []byte("\x00\x07\x81\x01\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("\x42\x98\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x05\x00\x01\x00\x01"), []byte("\x42\x98\x81\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x05\x00\x01\x00\x01"))
	got := func(reply []byte) bool { return new(upstreamQuestion).read(reply) }
	f.Fuzz(func(t *testing.T, query, reply []byte) {
		var q upstreamQuestion
		readable := q.read(query)
		if len(query) < dnsHeaderLen {
			if readable {
				t.Fatalf("%x has no header, and a question", query)
			}
			return
		}
		m, err := dnswire.Parse(query)
		if err == nil && len(m.Questions) > 0 {
			// a pointer into the header is not read as a name (RFC 1035 4.1.4), and dnswire takes one
			if first := m.Questions[0]; !readable && !bytes.Contains(query, []byte{0xc0}) || readable && (q.typ != first.Qtype || q.class != first.Qclass) {
				t.Fatalf("%x: the question reads as type %d class %d (%t), and dnswire reads %+v", query, q.typ, q.class, readable, first)
			}
		}
		if readable && !udpReplyFor(query, asResponse(query), &q, readable) {
			t.Fatalf("a reply that repeats the question of %x is not taken for one to it", query)
		}
		taken := udpReplyFor(query, reply, &q, readable)
		response := len(reply) >= dnsHeaderLen && bytes.Equal(reply[:2], query[:2]) && reply[2]&0x80 != 0
		if taken && !response {
			t.Fatalf("%x was taken for a reply to %x", reply, query)
		}
		// a reply without a question is an error, or cut short
		if response && binary.BigEndian.Uint16(reply[4:]) == 0 && taken != (reply[3]&0x0f != 0 || reply[2]&0x02 != 0) {
			t.Fatalf("%x, without a question, taken for a reply to %x: %t", reply, query, taken)
		}
		r, errR := dnswire.Parse(reply)
		if response && readable && got(reply) && err == nil && errR == nil && len(m.Questions) > 0 && len(r.Questions) > 0 {
			a, b := m.Questions[0], r.Questions[0]
			if same := local.ASCIILower(a.Name) == local.ASCIILower(b.Name) && a.Qtype == b.Qtype && a.Qclass == b.Qclass; taken != same {
				t.Fatalf("%x, about %+v, taken for a reply to %x, about %+v: %t", reply, b, query, a, taken)
			}
		}
	})
}

// An answer that the gateway makes itself is a message that both readers take, a response under the query's id that repeats its question,
// with an OPT record only for a query that has one (RFC 6891 7).
func FuzzOwnAnswers(f *testing.F) {
	addr := netip.MustParseAddr("192.0.2.1")
	names, err := newNameAnswers("fw.example.lan", []string{"192.0.2.1=192.0.2.1"})
	if err != nil {
		f.Fatal(err)
	}
	discovery, err := newDDR("fw.example.lan", nil, nil, nil, nil)
	if err != nil {
		f.Fatal(err)
	}
	records := local.New([]local.Record{{Name: "host.example.lan", Addrs: []netip.Addr{addr, netip.MustParseAddr("2001:db8::1")}}})
	for _, name := range []string{"fw.example.lan.", "_dns.resolver.arpa.", "resolver.arpa.", "HOST.example.lan.", "1.2.0.192.in-addr.arpa.", "other.example."} {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeSOA, dnsmessage.TypePTR, dnsmessage.TypeSVCB, dnsmessage.TypeALL} {
			f.Add(ddrQuery(f, 7, name, typ, 0))
			f.Add(ddrQuery(f, 7, name, typ, 1232))
		}
	}
	f.Fuzz(func(t *testing.T, query []byte) {
		for who, answer := range map[string]struct {
			reply []byte
			rcode uint16
		}{
			"the DNS name": {names.answer(query, addr, true), 0}, "discovery": {discovery.answer(query, addr, true), 0}, "the local records": {records.Answer(query), 0},
			"a refusal": {buildRefused(query), 5}, "a failure": {buildServfail(query), 2},
		} {
			reply := answer.reply
			if reply == nil {
				if len(query) >= dnsHeaderLen && strings.HasPrefix(who, "a ") {
					t.Fatalf("%s: no reply to %x", who, query)
				}
				continue
			}
			var other dnsmessage.Message
			m, err := dnswire.Parse(reply)
			if err != nil || other.Unpack(reply) != nil {
				t.Fatalf("%s answers %x with %x, which does not parse (%v)", who, query, reply, err)
			}
			if !bytes.Equal(reply[:2], query[:2]) || m.Flags&dnswire.QR == 0 || m.Flags&0xF != answer.rcode || len(m.Questions) > 1 {
				t.Fatalf("%s answers %x with %x", who, query, reply)
			}
			q, err := dnswire.Parse(query)
			if err != nil {
				continue
			}
			if len(m.Questions) == 1 && (len(q.Questions) == 0 || m.Questions[0] != q.Questions[0]) || len(m.Questions) == 0 && !strings.HasPrefix(who, "a ") {
				t.Fatalf("%s answers %x, about %+v, with the question %+v", who, query, q.Questions, m.Questions)
			}
			isOPT := func(rr dnswire.RR) bool { return rr.Rtype == dnswire.TYPE_OPT }
			if slices.ContainsFunc(m.Additional, isOPT) && !slices.ContainsFunc(q.Additional, isOPT) {
				t.Fatalf("%s answers %x, which has no OPT record, with one: %x", who, query, reply)
			}
		}
	})
}

// The keepalive option is found exactly where another reader of the options finds it, when each option ends within its record.
func FuzzTCPKeepalive(f *testing.F) {
	f.Add(ddrQuery(f, 7, "a.example.", dnsmessage.TypeA, 1232), []byte("\x00\x0b\x00\x00"))
	f.Add(ddrQuery(f, 7, "a.example.", dnsmessage.TypeA, 1232), []byte("\x00\x0c\x00\x04\x00\x0b\x00\x00"))
	cut := ddrQuery(f, 7, "a.example.", dnsmessage.TypeA, 1232)
	f.Add(append(cut[:len(cut)-1], "\x02\x00\x0b\x00\x00"...), []byte(nil)) // the record ends within the option, and the message does not
	f.Fuzz(func(t *testing.T, wire, options []byte) {
		if len(options) > 0 && len(options) < 1024 && len(wire) > 12 && bytes.HasSuffix(wire, []byte{0, 0}) { // the OPT record of a seed, still empty
			wire = append(binary.BigEndian.AppendUint16(bytes.Clone(wire[:len(wire)-2]), uint16(len(options))), options...)
		}
		found := hasTCPKeepalive(wire)
		m, err := dnswire.Parse(wire)
		if err != nil {
			return
		}
		want, whole := false, true
		if i := slices.IndexFunc(m.Additional, func(rr dnswire.RR) bool { return rr.Rtype == dnswire.TYPE_OPT }); i >= 0 {
			data := m.Additional[i].Rdata
			for len(data) >= 4 && len(data)-4 >= int(binary.BigEndian.Uint16(data[2:])) {
				want = want || binary.BigEndian.Uint16(data) == optTCPKeepalive
				data = data[4+int(binary.BigEndian.Uint16(data[2:])):]
			}
			whole = len(data) == 0
		}
		if whole && (found && !want || want && !found && new(dnsmessage.Message).Unpack(wire) == nil) {
			t.Fatalf("keepalive in %x: %t, want %t", wire, found, want)
		}
	})
}

// byteConn is a connection whose client sent data and closed.
type byteConn struct {
	net.Conn
	*bytes.Reader
}

func (c byteConn) Read(b []byte) (int, error)    { return c.Reader.Read(b) }
func (byteConn) SetReadDeadline(time.Time) error { return nil }

// A stream over TCP is its length-prefixed messages in order, and one over QUIC is one of them with nothing after it (RFC 9250 4.2).
func FuzzFraming(f *testing.F) {
	for _, stream := range []string{"", "\x00", "\x00\x00", "\x00\x03abc", "\x00\x03ab", "\x00\x03", "\x00\x03abcd", "\x00\x01a\x00\x02bc", "\xff\xffa"} {
		f.Add([]byte(stream))
	}
	g := &gateway{tcpIdle: time.Minute}
	f.Fuzz(func(t *testing.T, stream []byte) {
		one, err := readDoQQuery(bytes.NewReader(stream))
		if whole := len(stream) >= 2 && int(binary.BigEndian.Uint16(stream)) == len(stream)-2; whole != (err == nil) || whole && !bytes.Equal(one, stream[2:]) {
			t.Fatalf("the DoQ stream %x reads as %x (%v)", stream, one, err)
		}
		conn := byteConn{Reader: bytes.NewReader(stream)}
		rest := stream
		for {
			wire, err := g.readQuery(context.Background(), conn)
			if err != nil {
				if cut := len(rest) != 0; cut == (err == io.EOF) || cut && !errors.Is(err, io.ErrUnexpectedEOF) || len(rest) >= 2 && len(rest)-2 >= int(binary.BigEndian.Uint16(rest)) {
					t.Fatalf("the TCP stream %x ended with %v at %x", stream, err, rest)
				}
				return
			}
			if len(rest) < 2 || len(rest)-2 < len(wire) || int(binary.BigEndian.Uint16(rest)) != len(wire) || !bytes.Equal(wire, rest[2:2+len(wire)]) {
				t.Fatalf("the TCP stream %x gave %x at %x", stream, wire, rest)
			}
			rest = rest[2+len(wire):]
		}
	})
}
