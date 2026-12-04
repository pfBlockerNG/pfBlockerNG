package forward

import (
	"context"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#4410 review): a server named by host is resolved through the bootstrap once per query, not once per transport. An
// Encrypted (Auto) server whose name the bootstrap does not resolve asks the bootstrap as often as an Encrypted (DoT) one does.
func TestAServerNamedByHostIsResolvedOncePerQueryWhateverItsTransports(t *testing.T) {
	asked := map[Transport]int32{}
	for _, row := range []Transport{DoT, Auto} {
		boot := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message { // NOERROR, no address
			return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
		})
		r := newRouter(t, Config{Servers: []Server{{Transport: row, Host: "dns.test"}}, Bootstrap: []netip.AddrPort{boot.addr}}, newClock(), Seams{})
		if out := r.Exchange(context.Background(), query(t, "once.example.", dnsmessage.TypeA, false, false), nil); out != nil {
			t.Fatalf("%s: answered although the server's name did not resolve", row)
		}
		asked[row] = boot.asked.Load()
	}
	if asked[DoT] == 0 || asked[Auto] != asked[DoT] {
		t.Errorf("the bootstrap was asked %d times for Encrypted (Auto), %d for (DoT); want as often: once per query", asked[Auto], asked[DoT])
	}
}
