package forward

import (
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#6544, RFC 6891 section 1, RFC 9715 R5): EDNS is between two neighbours. Whatever a client says it can receive, a server is
// told what pfB-DNS can receive; DO stays the client's. For a client without EDNS a server is told the same (#6551).
func TestAServerIsToldTheUDPSizeOfPfbDNSNotOfTheClient(t *testing.T) {
	type edns struct {
		size uint16
		do   bool
	}
	got := make(chan *edns, 1)
	server := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		var e *edns
		if len(q.Additionals) == 1 {
			h := q.Additionals[0].Header
			e = &edns{uint16(h.Class), h.DNSSECAllowed()}
		}
		got <- e
		return aRecord("192.0.2.1", 60)(q)
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: server.addr}}}, newClock(), Seams{})
	for _, client := range []*edns{nil, {100, false}, {512, true}, {1232, false}, {4096, true}, {65535, false}} {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x4298, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		want := &edns{1232, false}
		if client != nil {
			opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 10, Data: make([]byte, 8)}}}}
			_ = opt.Header.SetEDNS0(int(client.size), dnsmessage.RCodeSuccess, client.do)
			m.Additionals = []dnsmessage.Resource{opt}
			want.do = client.do
		}
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		sent := string(wire)
		ask(t, r, wire)
		if e := <-got; !reflect.DeepEqual(e, want) {
			t.Errorf("a client with %+v: the server sees %+v, want %+v", client, e, want)
		}
		if string(wire) != sent {
			t.Errorf("a client with %+v: its query was changed, and its reply is cut by the size in it", client)
		}
	}
}
