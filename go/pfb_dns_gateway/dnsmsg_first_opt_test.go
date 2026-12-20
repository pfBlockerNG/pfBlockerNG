package main

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// A message carries one OPT record (RFC 6891 6.1.1): hasTCPKeepalive judges the first, as clientOPT does, and never
// unpacks a record after it.
func TestHasTCPKeepaliveJudgesTheFirstOPTRecordOnly(t *testing.T) {
	stacked := func(codes ...uint16) []byte {
		t.Helper()
		var extra []dnsmessage.Resource
		for _, code := range codes {
			opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: code, Data: []byte{0, 0}}}}}
			if err := opt.Header.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
				t.Fatal(err)
			}
			extra = append(extra, opt)
		}
		wire, err := (&dnsmessage.Message{
			Header:      dnsmessage.Header{RecursionDesired: true},
			Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName("example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Additionals: extra,
		}).Pack()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	for _, c := range []struct {
		name  string
		codes []uint16
		want  bool
	}{
		{"padding, then keepalive", []uint16{ednsPadding, ednsTCPKeepalive}, false},
		{"keepalive, then padding", []uint16{ednsTCPKeepalive, ednsPadding}, true},
	} {
		if got := hasTCPKeepalive(stacked(c.codes...)); got != c.want {
			t.Errorf("OPT records %s: hasTCPKeepalive = %v, want %v (the first OPT record decides)", c.name, got, c.want)
		}
	}
}
