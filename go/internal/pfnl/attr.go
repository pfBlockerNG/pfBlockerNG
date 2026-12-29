package pfnl

import (
	"bytes"
	"net/netip"
)

// attrs is the attributes of a message, or of one that holds others.
type attrs []field

type field struct {
	id    uint16
	value []byte
}

const (
	alignment  = 4      // a message and an attribute start at a multiple of it
	attrHeader = 4      // the length and the number of an attribute
	attrIDAt   = 2      // where the number is in it
	attrIDMask = 0x3fff // the number without its two flag bits
)

// align is a length up to the start of what follows.
func align(n int) int { return (n + alignment - 1) &^ (alignment - 1) }

func parse(b []byte) (out attrs, err error) {
	for len(b) > 0 {
		if len(b) < attrHeader {
			return nil, errShort
		}
		n := int(le.Uint16(b))
		if n < attrHeader || n > len(b) {
			return nil, errShort
		}
		out = append(out, field{le.Uint16(b[attrIDAt:]) & attrIDMask, b[attrHeader:n]})
		b = b[min(align(n), len(b)):]
	}
	return out, nil
}

func (a attrs) get(id uint16) []byte {
	for _, f := range a {
		if f.id == id {
			return f.value
		}
	}
	return nil
}

func (a attrs) num(id uint16) (v uint64) {
	for i, b := range a.get(id) {
		if i < 8 {
			v |= uint64(b) << (8 * i)
		}
	}
	return v
}

func (a attrs) text(id uint16) string {
	s, _, _ := bytes.Cut(a.get(id), []byte{0})
	return string(s)
}

// FreeBSD's numbers of the address families.
const inet, inet6 = 2, 28

// ip is an address of 16 bytes, of which IPv4 uses the first 4.
func (a attrs) ip(id uint16, family uint8) (netip.Addr, bool) {
	b := a.get(id)
	if len(b) != 16 {
		return netip.Addr{}, false
	}
	if family == inet {
		b = b[:4]
	}
	return netip.AddrFromSlice(b)
}

func attr(id uint16, value []byte) []byte {
	b := le.AppendUint16(nil, uint16(attrHeader+len(value)))
	b = le.AppendUint16(b, id)
	b = append(b, value...)
	return append(b, make([]byte, align(len(b))-len(b))...)
}

func nest(id uint16, inner ...[]byte) []byte { return attr(id, bytes.Join(inner, nil)) }
func str(id uint16, s string) []byte         { return attr(id, append([]byte(s), 0)) }
func u8(id uint16, v uint8) []byte           { return attr(id, []byte{v}) }
func u32(id uint16, v uint32) []byte         { return attr(id, le.AppendUint32(nil, v)) }
