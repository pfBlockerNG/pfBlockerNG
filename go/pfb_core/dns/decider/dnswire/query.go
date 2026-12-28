package dnswire

import "encoding/binary"

// The RCODEs a query is refused with. BADVERS is an extended one (RFC 6891): its high bits go in the OPT record.
const (
	RCODE_FORMERR = 1
	RCODE_NOTIMP  = 4
	RCODE_REFUSED = 5
	RCODE_BADVERS = 16
)

// ParseQuery reads a client's query, at most as far as it takes to know whether DNSBL can decide it. The header is checked
// first, so a hostile packet costs no more than a copy of it.
//
// refusal is 0 for a query that DNSBL decides, else the RCODE Unbound gives a query of that shape: only Unbound may be
// sent it, as it is, and every other route answers with refusal. An error means that no query can be read: FORMERR on
// every route. query is never nil; it has the header alone when no more was read.
func ParseQuery(wire []byte) (query *Message, refusal int, err error) {
	if len(wire) < _HEADER_SIZE {
		return &Message{}, 0, &WireError{"short header"}
	}
	at := func(i int) uint16 { return binary.BigEndian.Uint16(wire[i:]) }
	header := &Message{ID: at(0), Flags: at(2)}
	if header.Flags&OPCODE_MASK != 0 {
		return header, RCODE_NOTIMP, nil
	}
	if at(4) != 1 {
		return header, 0, &WireError{"not one question"}
	}
	if header.Flags&TC != 0 || at(6) != 0 || at(8) != 0 || at(10) > 1 {
		return header, RCODE_FORMERR, nil
	}
	if query, err = Parse(wire); err != nil {
		return header, 0, err
	}
	for _, rr := range query.Additional {
		if rr.Name != "." || rr.Rtype != TYPE_OPT {
			return query, RCODE_FORMERR, nil
		}
		if (rr.TTL>>16)&0xFF != 0 { // the EDNS version
			return query, RCODE_BADVERS, nil
		}
	}
	if c := query.Questions[0].Qclass; c != CLASS_IN && c != CLASS_ANY {
		return query, RCODE_REFUSED, nil
	}
	return query, 0, nil
}
