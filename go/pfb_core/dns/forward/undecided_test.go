package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// asked is a query for www.corp.example with the header fields given and tail after its question.
func asked(flags uint16, qtype, qclass uint16, answers, authority, additional uint16, tail ...[]byte) []byte {
	var b []byte
	for _, v := range []uint16{0x4298, flags, 1, answers, authority, additional} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	b = append(b, "\x03www\x04corp\x07example\x00"...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, qclass)
	return append(b, slices.Concat(tail...)...)
}

// Scenario: Unbound refuses a query that the decider leaves to it, so no other server may answer one.
//
// Given a server that would answer anything, and its reply for the same question in the cache,
// when such a query takes the server's route (Standalone, a domain override, the fallback),
// then it gets the error Unbound gives it, and neither the server nor the cache answers;
// and when it takes Unbound's own route, then Unbound gets the client's bytes and its reply is the answer.
func TestOnlyUnboundIsAskedWhatTheDeciderLeavesToIt(t *testing.T) {
	const rd, in = 0x0100, 1
	record := []byte("\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01")
	opt := func(version byte) []byte { return []byte{0, 0, 41, 4, 208, 0, version, 0, 0, 0, 0} }
	shapes := []struct {
		name  string
		wire  []byte
		rcode dnsmessage.RCode // of the header: BADVERS is 16, whose low bits are 0
	}{
		{"TC", asked(rd|0x0200, 1, in, 0, 0, 0), dnsmessage.RCodeFormatError},
		{"opcode STATUS", asked(rd|2<<11, 1, in, 0, 0, 0), dnsmessage.RCodeNotImplemented},
		{"opcode NOTIFY", asked(rd|4<<11, 1, in, 0, 0, 0), dnsmessage.RCodeNotImplemented},
		{"opcode UPDATE", asked(5<<11, 6, in, 0, 1, 0, record), dnsmessage.RCodeNotImplemented},
		{"an answer record", asked(rd, 1, in, 1, 0, 0, record), dnsmessage.RCodeFormatError},
		{"an authority record", asked(rd, 1, in, 0, 1, 0, record), dnsmessage.RCodeFormatError},
		{"two OPT records", asked(rd, 1, in, 0, 0, 2, opt(0), opt(0)), dnsmessage.RCodeFormatError},
		{"an additional record that is not an OPT", asked(rd, 1, in, 0, 0, 1, record), dnsmessage.RCodeFormatError},
		{"EDNS version 1", asked(rd, 1, in, 0, 0, 1, opt(1)), dnsmessage.RCodeSuccess},
		{"class CH", asked(rd, 1, 3, 0, 0, 0), dnsmessage.RCodeRefused},
		{"class HS", asked(rd, 1, 4, 0, 0, 0), dnsmessage.RCodeRefused},
		{"AXFR", asked(rd, 252, in, 0, 0, 0), dnsmessage.RCodeRefused},
		{"IXFR", asked(rd, 251, in, 0, 0, 0), dnsmessage.RCodeRefused},
		{"AXFR and EDNS version 1", asked(rd, 252, in, 0, 0, 1, opt(1)), dnsmessage.RCodeRefused},
	}
	ordinary := asked(rd, 1, in, 0, 0, 0)
	for _, route := range []struct {
		name string
		cfg  func(s []Server) Config
	}{
		{"Standalone", func(s []Server) Config { return Config{Servers: s} }},
		{"a domain override", func(s []Server) Config {
			return Config{Unbound: true, Domains: []DomainRoute{{Domain: "corp.example", Servers: s}}}
		}},
		{"the fallback", func(s []Server) Config { return Config{Unbound: true, Fallback: s} }},
	} {
		server := newPlainServer(t, aRecord("192.0.2.7", 300))
		cfg := route.cfg([]Server{{Transport: UDP, Addr: server.addr}})
		cfg.CacheSize, cfg.CacheMax = 10, time.Hour
		r := newRouter(t, cfg, newClock(), Seams{})
		r.down.Store(cfg.Fallback != nil) // it serves only then (#6532)
		if m := ask(t, r, ordinary); len(m.Answers) != 1 || server.asked.Load() != 1 {
			t.Fatalf("%s: an ordinary query got %d answers from %d exchanges, want the server's one", route.name, len(m.Answers), server.asked.Load())
		}
		for _, s := range shapes {
			m := ask(t, r, s.wire)
			if m.RCode != s.rcode || !m.Response || m.ID != 0x4298 || len(m.Answers) != 0 {
				t.Errorf("%s, %s: rcode %v, id %#x and %d answers, want %v, the query's id and none", route.name, s.name, m.RCode, m.ID, len(m.Answers), s.rcode)
			}
			if s.name == "EDNS version 1" && (len(m.Additionals) != 1 || m.Additionals[0].Header.TTL>>24 != 1) {
				t.Errorf("%s, %s: additionals %+v, want the OPT of a BADVERS", route.name, s.name, m.Additionals)
			}
			if n := server.asked.Load(); n != 1 {
				t.Errorf("%s, %s: the server was asked", route.name, s.name)
				server.asked.Store(1)
			}
		}
		if ask(t, r, ordinary); server.asked.Load() != 1 {
			t.Errorf("%s: an ordinary query is no longer answered from the cache", route.name)
		}
	}

	r := newRouter(t, Config{Unbound: true}, newClock(), Seams{})
	for _, s := range shapes {
		var got []byte
		reply := r.Exchange(t.Context(), s.wire, func(_ context.Context, w []byte) []byte { got = w; return []byte("Unbound's own") })
		if !bytes.Equal(got, s.wire) || string(reply) != "Unbound's own" {
			t.Errorf("Unbound, %s: it was sent %x and the reply is %q, want the client's bytes and its reply", s.name, got, reply)
		}
	}
}
