// Package local is pfB-DNS's local records (#4298 section 2): the router's own name, host overrides, static DHCP mappings and
// Kea's leases, answered by pfB-DNS itself in both modes, with the PTR records of their addresses.
package local

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// TTL is the TTL of every local answer: leases come and go.
const TTL = 60

// Record is one name and its addresses.
type Record struct {
	Name  string // a host name with its domain; case and a trailing dot do not matter
	Addrs []netip.Addr
}

// Table answers the local names, and the PTR of each of their addresses (the first name that holds an address owns its PTR).
type Table struct {
	names map[string][]netip.Addr
	ptrs  map[string]string
}

// New is the Table of records, in order: an earlier record's address keeps its PTR.
func New(records []Record) *Table {
	t := &Table{names: map[string][]netip.Addr{}, ptrs: map[string]string{}}
	for _, r := range records {
		name := normal(r.Name)
		if name == "" || strings.Contains(name, " ") {
			continue
		}
		for _, a := range r.Addrs {
			a = a.Unmap().WithZone("")
			if !a.IsValid() || slices.Contains(t.names[name], a) {
				continue
			}
			t.names[name] = append(t.names[name], a)
			if _, held := t.ptrs[reverse(a)]; !held {
				t.ptrs[reverse(a)] = name
			}
		}
	}
	return t
}

// Len is the number of names the table answers.
func (t *Table) Len() int { return len(t.names) }

func normal(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// reverse is a's PTR owner name, without the trailing dot.
func reverse(a netip.Addr) string {
	var b strings.Builder
	if a.Is4() {
		v := a.As4()
		for i := 3; i >= 0; i-- {
			b.WriteString(strconv.Itoa(int(v[i])))
			b.WriteByte('.')
		}
		b.WriteString("in-addr.arpa")
		return b.String()
	}
	const hex = "0123456789abcdef"
	v := a.As16()
	for i := 15; i >= 0; i-- {
		b.WriteByte(hex[v[i]&0xf])
		b.WriteByte('.')
		b.WriteByte(hex[v[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString("ip6.arpa")
	return b.String()
}

// Answer is the reply to wire when it asks a local name or the PTR of a local address: its A, AAAA or PTR records, or NOERROR with
// none for another type of a local name. nil when wire is not about one.
func (t *Table) Answer(wire []byte) []byte {
	if t == nil || len(t.names) == 0 {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(wire)
	if err != nil || h.Response {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 || qs[0].Class != dnsmessage.ClassINET {
		return nil
	}
	q := qs[0]
	name := normal(q.Name.String())
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true}, Questions: qs}
	rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: TTL}
	if owner, ok := t.ptrs[name]; ok {
		if q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL {
			target, err := dnsmessage.NewName(owner + ".")
			if err != nil {
				return nil
			}
			rh.Type = dnsmessage.TypePTR
			reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.PTRResource{PTR: target}})
		}
		return pack(reply)
	}
	addrs, ok := t.names[name]
	if !ok {
		return nil
	}
	for _, a := range addrs {
		switch {
		case a.Is4() && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL):
			rh.Type = dnsmessage.TypeA
			reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AResource{A: a.As4()}})
		case a.Is6() && (q.Type == dnsmessage.TypeAAAA || q.Type == dnsmessage.TypeALL):
			rh.Type = dnsmessage.TypeAAAA
			reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	return pack(reply)
}

func pack(m dnsmessage.Message) []byte {
	wire, err := m.Pack()
	if err != nil {
		return nil
	}
	return wire
}
