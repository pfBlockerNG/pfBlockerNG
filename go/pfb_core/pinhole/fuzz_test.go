package pinhole

import (
	"bytes"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// A reply opens the firewall only for addresses that stand in it, never for the unspecified one, and for no more than maxReply.
func FuzzAddresses(f *testing.F) {
	name := dnsmessage.MustNewName("a.example.")
	h := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 300}
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: h, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}},
			{Header: h, Body: &dnsmessage.AResource{}},
			{Header: h, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 15: 1}}},
			{Header: h, Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: name, Params: []dnsmessage.SVCParam{
				{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 2, 192, 0, 2, 3}}}}}},
		}}
	wire, err := m.Pack()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Fuzz(func(t *testing.T, reply []byte) {
		found := addresses(reply)
		if len(found) > maxReply {
			t.Fatalf("%d addresses from %x", len(found), reply)
		}
		for a, ttl := range found {
			if a.IsUnspecified() || a.Is4In6() || !bytes.Contains(reply, a.AsSlice()) || ttl < 0 {
				t.Fatalf("%x opens the firewall for %s for %s", reply, a, ttl)
			}
		}
	})
}
