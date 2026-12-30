package forward

import (
	"bytes"
	"encoding/binary"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

const (
	optPadding = 12    // the EDNS Padding option (RFC 7830)
	queryBlock = 128   // what a query is padded to a multiple of (RFC 8467 4.1)
	replyBlock = 468   // and a reply
	maxMessage = 65535 // the largest DNS message
)

// optRecord is where a message's first OPT record is: it begins at start, its options at data, and it ends at end; before is how many
// additional records come before it. start is 0 when there is none. last is where the message's last record ends.
type optRecord struct{ start, data, end, before, last int }

// findOPT is wire's OPT record; false when wire has not one question, or not all the records it counts.
func findOPT(wire []byte) (o optRecord, ok bool) {
	off := questionEnd(wire)
	if off == 0 {
		return o, false
	}
	first := int(binary.BigEndian.Uint16(wire[6:])) + int(binary.BigEndian.Uint16(wire[8:])) // of the additional records
	for i := range first + int(binary.BigEndian.Uint16(wire[10:])) {
		start := off
		if off = skipName(wire, off); off == 0 || off+10 > len(wire) {
			return o, false
		}
		data := off + 10
		if off = data + int(binary.BigEndian.Uint16(wire[data-2:])); off > len(wire) {
			return o, false
		}
		if o.start == 0 && i >= first && binary.BigEndian.Uint16(wire[data-10:]) == dnswire.TYPE_OPT {
			o = optRecord{start: start, data: data, end: off, before: i - first}
		}
	}
	o.last = off
	return o, true
}

// Pad is wire with an EDNS Padding option that brings it to a multiple of block bytes, in an OPT record of its own when it has none.
// A message with a record after its OPT record, or without room for the option, stays as it is.
func Pad(wire []byte, block int) []byte {
	o, ok := findOPT(wire)
	if !ok || o.start != 0 && o.end != o.last {
		return wire
	}
	out := bytes.Clone(wire[:o.last])
	if o.start == 0 {
		out = append(out, 0, 0, byte(dnswire.TYPE_OPT), byte(dnswire.EDNS_UDP_SIZE>>8), byte(dnswire.EDNS_UDP_SIZE&0xff), 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
		o.data = len(out)
	}
	size := len(out) + 4 // the option's code and length
	if size > maxMessage {
		return wire
	}
	n := min((block-size%block)%block, maxMessage-size)
	out = append(out, 0, optPadding, byte(n>>8), byte(n))
	out = append(out, make([]byte, n)...)
	binary.BigEndian.PutUint16(out[o.data-2:], uint16(len(out)-o.data))
	return out
}

// PadReply is reply as it goes over DoT, DoH or DoQ to the client that asked query: padded when query has an OPT record, whether or not
// it was padded itself. RFC 9250 5.4 wants every DoQ reply padded, and RFC 7830 4 allows it on the others, but not without EDNS.
func PadReply(query, reply []byte) []byte {
	if o, ok := findOPT(query); !ok || o.start == 0 {
		return reply
	}
	return Pad(WithOPT(query, reply), replyBlock)
}

// WithOPT is reply with an OPT record when query has one and reply does not (RFC 6891 6.1.1): pfB-DNS's UDP size and the DO bit of query
// (RFC 3225 3). A reply without room for the record's 11 bytes stays as it is.
func WithOPT(query, reply []byte) []byte {
	q, ok := findOPT(query)
	if !ok || q.start == 0 {
		return reply
	}
	r, ok := findOPT(reply)
	if !ok || r.start != 0 || r.last > maxMessage-11 {
		return reply
	}
	do := query[q.data-4] & 0x80
	out := append(bytes.Clone(reply[:r.last]), 0, 0, byte(dnswire.TYPE_OPT), byte(dnswire.EDNS_UDP_SIZE>>8), byte(dnswire.EDNS_UDP_SIZE&0xff), 0, 0, do, 0, 0, 0)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	return out
}

// unpadded is an encrypted server's reply to query, as Pad sent it, for the client that asked query: without the padding, which hid the
// reply's length on the way here, and without an OPT record when query has none (RFC 6891 7). What it changes has no record after the
// OPT record: servers put it last, and a compressed name in a later record could point past the bytes that go.
func unpadded(query, reply []byte) []byte {
	o, ok := findOPT(reply)
	if !ok || o.start == 0 {
		return reply
	}
	if binary.BigEndian.Uint16(query[10:]) == 0 {
		binary.BigEndian.PutUint16(reply[10:], uint16(o.before))
		return reply[:o.start]
	}
	kept, found := reply[:o.data], false
	for at := o.data; at+4 <= o.end; {
		next := min(at+4+int(binary.BigEndian.Uint16(reply[at+2:])), o.end)
		if binary.BigEndian.Uint16(reply[at:]) == optPadding {
			found = true
		} else {
			kept = append(kept, reply[at:next]...) // over what was read already
		}
		at = next
	}
	if !found {
		return reply
	}
	binary.BigEndian.PutUint16(reply[10:], uint16(o.before+1))
	binary.BigEndian.PutUint16(kept[o.data-2:], uint16(len(kept)-o.data))
	return kept
}
