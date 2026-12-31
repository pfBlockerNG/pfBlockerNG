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

// findOPT is wire's OPT record; false when wire has more than one question, one that cannot be read, or not all the records it counts. A server's bare error has no
// question.
func findOPT(wire []byte) (o optRecord, ok bool) {
	off := questionEnd(wire)
	if off == 0 && len(wire) >= 12 && binary.BigEndian.Uint16(wire[4:]) == 0 {
		off = 12
	}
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
		out = addOPT(out, 0)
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
	return addOPT(reply[:r.last], query[q.data-4]&doBit)
}

const doBit = 0x80 // in the first of an OPT record's two bytes of flags

// addOPT is a copy of wire, which ends with its last record, with an OPT record of pfB-DNS: its UDP size, the flag do, and no option.
func addOPT(wire []byte, do byte) []byte {
	out := append(bytes.Clone(wire), 0, 0, byte(dnswire.TYPE_OPT), byte(dnswire.EDNS_UDP_SIZE>>8), byte(dnswire.EDNS_UDP_SIZE&0xff), 0, 0, do, 0, 0, 0)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	return out
}

// forClient is a server's reply to pfB-DNS as the client that asked query gets it, over the bytes of reply. The OPT record is between two
// neighbours (RFC 6891 6.1.1): the client gets pfB-DNS's UDP size and its own DO bit, with the server's error code and options, and no
// record when it sent none (RFC 6891 7).
func forClient(query, reply []byte) []byte {
	q, _ := findOPT(query)
	if q.start == 0 {
		return withoutOPT(reply)
	}
	if o, ok := findOPT(reply); ok && o.start != 0 {
		binary.BigEndian.PutUint16(reply[o.data-8:], dnswire.EDNS_UDP_SIZE)
		reply[o.data-4], reply[o.data-3] = query[q.data-4]&doBit, 0
		return reply
	}
	return WithOPT(query, reply)
}

// withoutOPT is wire without its OPT record, over the bytes of wire. A record after the OPT record goes too: servers put the OPT record
// last, and a compressed name in a later record could point past the bytes that go.
func withoutOPT(wire []byte) []byte {
	o, ok := findOPT(wire)
	if !ok || o.start == 0 {
		return wire
	}
	binary.BigEndian.PutUint16(wire[10:], uint16(o.before))
	return wire[:o.start]
}

// unpadded is an encrypted server's reply without the padding, which hid its length on the way here. What it changes has no record after
// the OPT record, as in withoutOPT.
func unpadded(reply []byte) []byte {
	o, ok := findOPT(reply)
	if !ok || o.start == 0 {
		return reply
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
