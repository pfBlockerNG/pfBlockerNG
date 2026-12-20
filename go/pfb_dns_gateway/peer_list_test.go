package main

import (
	"net/netip"
	"testing"
)

func peersListed(g *gateway) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.peers)
}

// The list of connections a deny ends holds open connections only: one that closes, on any transport, leaves it, and a
// stopped gateway is told of no later ACL change.
func TestTheConnectionsADenyEndsAreListedOnlyWhileOpen(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(echoAnswer)
	m := newTLSMaterial(t)
	dotAddr, dohAddr, doqAddr := r.serveDoT(m), r.serveDoH(m), r.serveDoQ(m)

	tcp := r.tcpClient(clientAllowed)
	tcpSend(t, tcp, buildQuery(t, 1, "tcp.example.", true))
	tcpReply(t, tcp)
	dot := dialDoT(t, dotAddr, m, clientAllowed)
	tcpSend(t, dot, buildQuery(t, 2, "dot.example.", true))
	tcpReply(t, dot)
	doh := newDoHClient(t, dohAddr, m, dohOptions{source: clientAllowed, h2: true})
	doh.do(doh.get(dnsParam(buildQuery(t, 0, "doh.example.", true))))
	doq := dialDoQ(t, doqAddr, m, clientAllowed)
	doq.query(doqQuery(t, "doq.example."))
	if n := peersListed(r.g); n != 4 {
		t.Fatalf("%d connections listed with one open per transport, want 4", n)
	}

	_ = tcp.Close()
	_ = dot.Close()
	doh.http.CloseIdleConnections()
	_ = doq.conn.CloseWithError(0, "")
	eventually(t, "every closed connection to leave the list", func() bool { return peersListed(r.g) == 0 })

	r.g.mu.Lock()
	r.g.peers = map[*peerConn]struct{}{{peer: func() netip.Addr { return netip.MustParseAddr(clientAllowed) }, hangUp: func() { t.Error("a stopped gateway hung up on a connection") }}: {}}
	r.g.mu.Unlock()
	r.g.stop()
	rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\n")
}
