package dnswire

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// foldedRecords is m with its owner names in lower case: Encode compresses a name onto an earlier one in another case.
func foldedRecords(m *Message) []RR {
	var out []RR
	for _, section := range [][]RR{m.Answers, m.Authority, m.Additional} {
		out = append(out, RR{Name: "section"})
		for _, rr := range section {
			rr.Name = strings.ToLower(rr.Name)
			out = append(out, rr)
		}
	}
	return out
}

// A message that parses encodes, and the result parses to the same message. Where dnsmessage, which nothing here is made from, reads
// the message too, both read the same header, questions and records.
func FuzzParse(f *testing.F) {
	name := dnsmessage.MustNewName("www.example.com.")
	head := func(typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name, Type: typ, Class: dnsmessage.ClassINET, TTL: 300}
	}
	for _, body := range []dnsmessage.ResourceBody{
		&dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
		&dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("example.com.")},
		&dnsmessage.SOAResource{NS: name, MBox: name, MinTTL: 60},
		&dnsmessage.SRVResource{Target: name},
		&dnsmessage.SVCBResource{Priority: 1, Target: name, Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamPort, Value: []byte{3, 85}}}},
	} {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Answers: []dnsmessage.Resource{{Header: head(dnsmessage.TypeA), Body: body}}, Additionals: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: 1232}, Body: &dnsmessage.OPTResource{}}}}
		wire, err := m.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 0xFFFF {
			return // no transport carries it
		}
		m, err := Parse(wire)
		if err != nil {
			return
		}
		out, err := Encode(m)
		if err != nil {
			t.Fatalf("%x parses to %+v, which does not encode: %v", wire, m, err)
		}
		again, err := Parse(out)
		if err != nil || again.ID != m.ID || again.Flags != m.Flags || len(again.Questions) != len(m.Questions) {
			t.Fatalf("%x encodes as %x, which reads as %+v (%v), not %+v", wire, out, again, err, m)
		}
		for i, q := range m.Questions {
			if got := again.Questions[i]; !strings.EqualFold(got.Name, q.Name) || got.Qtype != q.Qtype || got.Qclass != q.Qclass {
				t.Fatalf("%x encodes as %x: question %d is %+v, not %+v", wire, out, i, got, q)
			}
		}
		want, got := foldedRecords(m), foldedRecords(again)
		if len(want) != len(got) {
			t.Fatalf("%x encodes as %x: %d records, not %d", wire, out, len(got), len(want))
		}
		for i := range want {
			if w, g := want[i], got[i]; w.Name != g.Name || w.Rtype != g.Rtype || w.Rclass != g.Rclass || w.TTL != g.TTL || !bytes.Equal(w.Rdata, g.Rdata) {
				t.Fatalf("%x encodes as %x: record %d is %+v, not %+v", wire, out, i, g, w)
			}
		}

		var other dnsmessage.Message
		if other.Unpack(wire) != nil {
			return
		}
		text := func(n dnsmessage.Name) string {
			var labels [][]byte
			for _, l := range strings.Split(strings.TrimSuffix(n.String(), "."), ".") {
				if l != "" {
					labels = append(labels, []byte(l))
				}
			}
			return LabelsToText(labels)
		}
		if other.ID != m.ID || other.Response != (m.Flags&QR != 0) || other.Truncated != (m.Flags&TC != 0) || len(other.Questions) != len(m.Questions) {
			t.Fatalf("%x reads as %+v, and dnsmessage reads %+v", wire, m, other.GoString())
		}
		for i, q := range other.Questions {
			if w := m.Questions[i]; text(q.Name) != w.Name || uint16(q.Type) != w.Qtype || uint16(q.Class) != w.Qclass {
				t.Fatalf("%x: question %d reads as %+v, and dnsmessage reads %s", wire, i, w, q.GoString())
			}
		}
		for s, section := range [][]dnsmessage.Resource{other.Answers, other.Authorities, other.Additionals} {
			ours := [][]RR{m.Answers, m.Authority, m.Additional}[s]
			if len(section) != len(ours) {
				t.Fatalf("%x: section %d has %d records, and dnsmessage reads %d", wire, s, len(ours), len(section))
			}
			for i, rr := range section {
				if h, w := rr.Header, ours[i]; text(h.Name) != w.Name || uint16(h.Type) != w.Rtype || uint16(h.Class) != w.Rclass || h.TTL != w.TTL {
					t.Fatalf("%x: record %d of section %d reads as %+v, and dnsmessage reads %s", wire, i, s, w, h.GoString())
				}
			}
		}
	})
}
