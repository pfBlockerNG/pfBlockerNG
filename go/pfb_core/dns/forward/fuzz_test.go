package forward

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// Fuzz targets for the queries and replies that a route handles by their bytes. `go test` runs them over their seeds and
// testdata/fuzz/<target>/; `scripts/fuzz.sh` explores from there.

// fuzzMessage is a message for name with the given EDNS options (nil: no OPT record).
func fuzzMessage(f *testing.F, h dnsmessage.Header, name string, options []dnsmessage.Option, answers ...dnsmessage.Resource) []byte {
	f.Helper()
	m := dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, Answers: answers}
	if options != nil {
		m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 4096, TTL: 0x8000}, Body: &dnsmessage.OPTResource{Options: options}}}
	}
	wire, err := m.Pack()
	if err != nil {
		f.Fatal(err)
	}
	return wire
}

// fuzzRecords are m's records but the OPT, for a comparison.
func fuzzRecords(m *dnswire.Message) []dnswire.RR {
	return slices.DeleteFunc(slices.Concat(m.Answers, m.Authority, m.Additional), func(rr dnswire.RR) bool { return rr.Rtype == dnswire.TYPE_OPT })
}

func sameRecords(a, b *dnswire.Message, ttl bool) bool {
	return slices.EqualFunc(fuzzRecords(a), fuzzRecords(b), func(x, y dnswire.RR) bool {
		return x.Name == y.Name && x.Rtype == y.Rtype && x.Rclass == y.Rclass && (!ttl || x.TTL == y.TTL) && bytes.Equal(x.Rdata, y.Rdata)
	})
}

// rcodeOf is the whole error code of a reply that may have an OPT record.
func rcodeOf(reply []byte) int {
	code := int(reply[3] & 0x0f)
	if m, err := dnswire.Parse(reply); err == nil {
		for _, rr := range m.Additional {
			code |= int(rr.TTL>>24) << 4
		}
	}
	return code
}

// requirePadded requires that out, padded from in, has a multiple of block bytes or is in as it was, and is a message still.
func requirePadded(t *testing.T, in, out []byte, block int) {
	t.Helper()
	if len(out) > maxMessage {
		t.Fatalf("padded %x to %d bytes, over the largest message", in, len(out))
	}
	if !bytes.Equal(in, out) && len(out)%block != 0 && len(out) != maxMessage {
		t.Fatalf("padded %x to %d bytes, no multiple of %d", in, len(out), block)
	}
	before, err := dnswire.Parse(in)
	if err != nil {
		return
	}
	after, err := dnswire.Parse(out)
	if err != nil || !sameRecords(before, after, true) {
		t.Fatalf("padding %x made it %x: %v", in, out, err)
	}
}

// What refuse lets through goes to a server with the client's question and flags, and with an OPT record of pfB-DNS (RFC 6891 6.1.1);
// what it refuses gets an error under the query's id.
func FuzzForwardQuery(f *testing.F) {
	h := dnsmessage.Header{ID: 7, RecursionDesired: true}
	f.Add(fuzzMessage(f, h, "a.example.", nil))
	f.Add(fuzzMessage(f, h, "a.example.", []dnsmessage.Option{}))
	f.Add(fuzzMessage(f, h, "a.example.", []dnsmessage.Option{{Code: 8, Data: []byte{0, 1, 24, 0, 192, 0, 2}}, {Code: optPadding, Data: make([]byte, 60)}}))
	f.Fuzz(func(t *testing.T, query []byte) {
		if len(query) < 12 || len(query) > maxMessage {
			return // no transport hands these over
		}
		reply, refused := Refuse(query)
		if refused {
			if len(reply) < 12 || !bytes.Equal(reply[:2], query[:2]) || reply[2]&0x80 == 0 || rcodeOf(reply) == 0 {
				t.Fatalf("%x was refused with %x", query, reply)
			}
			return
		}
		orig := bytes.Clone(query)
		hop := hopEDNS(query)
		if !bytes.Equal(query, orig) {
			t.Fatalf("hopEDNS changed the client's query %x to %x", orig, query)
		}
		n := questionEnd(query)
		if len(hop) < n || !bytes.Equal(hop[:10], query[:10]) || !bytes.Equal(hop[12:n], query[12:n]) {
			t.Fatalf("%x reaches a server as %x, with another header or question", query, hop)
		}
		q, errQ := dnswire.Parse(query)
		m, err := dnswire.Parse(hop)
		if errQ != nil || err != nil || len(m.Additional) != 1 {
			t.Fatalf("%x reaches a server as %x (%v, %v)", query, hop, errQ, err)
		}
		do := uint32(0)
		if len(q.Additional) == 1 {
			do = q.Additional[0].TTL & 0x8000
		}
		if o := m.Additional[0]; o.Rtype != dnswire.TYPE_OPT || o.Rclass != dnswire.EDNS_UDP_SIZE || o.TTL != do || len(o.Rdata) != 0 {
			t.Fatalf("%x reaches a server with the OPT record %+v", query, o)
		}
		if _, again := Refuse(hop); again {
			t.Fatalf("%x is not refused, but what a server sees of it is: %x", query, hop)
		}
		requirePadded(t, hop, Pad(hop, queryBlock), queryBlock)
	})
}

// A reply that answers the query still answers it, with the same records, after the padding on the way in, from the cache, and with
// the padding on the way out. The cache raises no TTL, and never serves one past the time left.
func FuzzForwardReply(f *testing.F) {
	h := dnsmessage.Header{ID: 7, RecursionDesired: true}
	r := dnsmessage.Header{ID: 7, Response: true, RecursionDesired: true, RecursionAvailable: true}
	a := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("a.example."), Class: dnsmessage.ClassINET, TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}
	padding := []dnsmessage.Option{{Code: 15, Data: []byte{0, 3}}, {Code: optPadding, Data: make([]byte, 100)}}
	for _, options := range [][]dnsmessage.Option{nil, {}} {
		query := fuzzMessage(f, h, "a.example.", options)
		f.Add(query, fuzzMessage(f, r, "A.example.", nil, a))
		f.Add(query, fuzzMessage(f, r, "a.example.", padding, a))
		f.Add(query, fuzzMessage(f, r, "b.example.", nil, a))
	}
	upper := a
	upper.Header.Name = dnsmessage.MustNewName("A.example.")
	f.Add(fuzzMessage(f, h, "a.example.", nil), fuzzMessage(f, r, "A.example.", nil, upper)) // the record's name points into the question
	f.Add([]byte("\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03a.b\x07example\x00\x00\x01\x00\x01"), []byte("\x00\x07\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x03a.b\x07example\x00\x00\x01\x00\x01"))
	f.Add([]byte("\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01"), // an alias that points at the count of additional records
		[]byte("\x00\x07\x81\x80\x00\x01\x00\x01\x00\x00\x00\x01\x00\x00\x01\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x02\xc0\x0b\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01"), // an alias that points into its own TTL
		[]byte("\x00\x07\x81\x80\x00\x01\x00\x01\x00\x00\x00\x01\x00\x00\x01\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x02\xc0\x19\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"))
	clock := newClock()
	c := newCache(16, time.Hour, clock)
	f.Fuzz(func(t *testing.T, query, reply []byte) {
		if len(query) < 12 || len(query) > maxMessage || len(reply) > maxMessage {
			return
		}
		if _, refused := Refuse(query); refused {
			return
		}
		whole, err := dnswire.Parse(reply)
		if q, errQ := dnswire.Parse(query); errQ == nil && err == nil && len(whole.Questions) == 1 { // udpReplyFor has the same check in its target
			a, b := q.Questions[0], whole.Questions[0]
			same := bytes.Equal(query[:2], reply[:2]) && whole.Flags&dnswire.QR != 0 && foldASCII([]byte(a.Name)) == foldASCII([]byte(b.Name)) && a.Qtype == b.Qtype && a.Qclass == b.Qclass
			if n := questionEnd(reply); n != 0 && matches(query, reply) != same {
				t.Fatalf("%x, about %+v, answers %x, about %+v: %t", reply, b, query, a, !same)
			}
		}
		if !matches(query, reply) {
			return
		}
		bare := unpadded(bytes.Clone(reply))
		if binary.BigEndian.Uint16(query[10:]) == 0 {
			bare = forClient(query, bytes.Clone(reply))
		}
		if len(bare) > len(reply) || !matches(query, bare) {
			t.Fatalf("without its padding, the reply %x to %x is %x", reply, query, bare)
		}
		if o, ok := findOPT(reply); ok && err == nil && o.end == o.last {
			m, err := dnswire.Parse(bare)
			same := err == nil && sameRecords(whole, m, true)
			if binary.BigEndian.Uint16(query[10:]) == 0 && o.start != 0 { // by its bytes: a name may point at the count of records, which changes
				same = bytes.Equal(bare[:10], reply[:10]) && int(binary.BigEndian.Uint16(bare[10:])) == o.before && bytes.Equal(bare[12:], reply[12:o.start])
			}
			if !same {
				t.Fatalf("without its padding, the reply %x is %x: %v", reply, bare, err)
			}
			if o, _ := findOPT(bare); o.start != 0 && binary.BigEndian.Uint16(query[10:]) == 0 {
				t.Fatalf("a client without EDNS gets the OPT record of %x (RFC 6891 7)", bare)
			}
		}

		c.clear()
		key, ok := keyOf(query, "") // none for a label with a dot in it: such a query is never cached
		if ok {
			c.put(key, reply)
		}
		clock.advance(10 * time.Second)
		hit := c.get(key, query)
		if ttl, may := cacheTTL(reply); ok && hit == nil && may && ttl > 10*time.Second && len(reply) <= maxCached {
			t.Fatalf("the cache does not have the reply %x to %x after 10 of %v", reply, query, ttl)
		}
		if ok && hit != nil {
			if len(hit) != len(reply) || !matches(query, hit) || !bytes.Equal(hit[12:questionEnd(query)], query[12:questionEnd(query)]) {
				t.Fatalf("the cached reply %x answers %x with %x", reply, query, hit)
			}
			spelled := bytes.Clone(reply)
			copy(spelled[12:questionEnd(query)], query[12:]) // the client's own capitals, which a name that points into the question takes too
			if stored, err := dnswire.Parse(spelled); err == nil {
				served, errHit := dnswire.Parse(hit)
				if errHit != nil || !sameRecords(stored, served, false) { // then by its bytes: a name may point into a TTL, which the cache lowers
					rest := bytes.Clone(hit)
					for _, wire := range [][]byte{spelled, rest} {
						eachTTL(wire, func(ttl []byte) { clear(ttl) })
					}
					if !bytes.Equal(spelled[12:], rest[12:]) {
						t.Fatalf("the cached reply %x has other records: %x (%v)", reply, hit, errHit)
					}
				}
				if errHit != nil {
					return
				}
				least := ^uint32(0)
				for _, rr := range fuzzRecords(stored) {
					least = min(least, rr.TTL)
				}
				for _, rr := range fuzzRecords(served) {
					if uint64(rr.TTL)+10 > uint64(least) {
						t.Fatalf("10 s after it was stored, the reply %x, whose least TTL is %d, has the record %+v", reply, least, rr)
					}
				}
			}
			if x, _ := findOPT(reply); x.start != 0 && !bytes.Equal(hit[x.start:x.end], reply[x.start:x.end]) {
				t.Fatalf("the cache changed the OPT record of %x: %x", reply, hit)
			}
		}

		out := PadReply(query, reply)
		if !matches(query, out) {
			t.Fatalf("padded for its client, the reply %x to %x is %x", reply, query, out)
		}
		if err == nil {
			requirePadded(t, WithOPT(query, reply), out, replyBlock)
		}
	})
}
