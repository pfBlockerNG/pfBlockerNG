package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A deny served while a client is connected ends that client's connection at once, on every transport that holds one,
// whether or not the client sends anything: the deny is how the admin takes a slot back. A refused client keeps its
// connection until its next query, which is answered REFUSED, and a trusted front end, which carries other clients, keeps its connection.

func streamName(dot bool) string {
	if dot {
		return "dot"
	}
	return "tcp"
}

// streamDialer dials r's plain TCP listener, or for dot a DoT listener it starts, from a source address ("" = the default).
func streamDialer(t *testing.T, r *rig, dot bool) func(source string) net.Conn {
	t.Helper()
	if !dot {
		return r.tcpClient
	}
	m := newTLSMaterial(t)
	addr := r.serveDoT(m)
	return func(source string) net.Conn { return dialDoT(t, addr, m, source) }
}

func TestDenyEndsOpenTCPAndDoTConnectionsThatSendNothing(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
			r.autoAnswer(echoAnswer)
			dial := streamDialer(t, r, dot)
			denied, refused := dial("127.0.0.1"), dial("127.0.0.2")
			for i, c := range []net.Conn{denied, refused} {
				query := buildQuery(t, uint16(i+1), "example.", true)
				tcpSend(t, c, query)
				if reply := tcpReply(t, c); len(reply) < 12 || binary.BigEndian.Uint16(reply) != uint16(i+1) {
					t.Fatalf("before the change: reply %x, want the answer to query %d", reply, i+1)
				}
				r.nextQuery()
			}

			rewriteACL(t, r, "access-control: 127.0.0.1/32 deny\naccess-control: 127.0.0.2/32 refuse\n")
			requireHungUp(t, denied, "the deny, with nothing sent")

			query := buildQuery(t, 3, "refused.example.", true)
			tcpSend(t, refused, query)
			requireRefused(t, query, tcpReply(t, refused))
			r.requireNoOtherQuery()
		})
	}
}

// A deny ends a TCP or DoT connection that waits with its pipeline full, and frees its slot at once: the queries the decider
// still holds are given up, not waited for until they finish or time out.
func TestDenyFreesTheSlotOfAConnectionWaitingWithItsPipelineFull(t *testing.T) {
	for _, dot := range []bool{false, true} {
		t.Run(streamName(dot), func(t *testing.T) {
			r := newRig(t, rigConfig{acl: "access-control: 127.0.0.0/8 allow\n"})
			c := streamDialer(t, r, dot)("127.0.0.1")
			for i := range connPipeline {
				tcpSend(t, c, buildQuery(t, uint16(i+1), "held.example.", true))
				r.recvQuery() // the decider holds it and never answers
			}
			tcpSend(t, c, buildQuery(t, connPipeline+1, "unread.example.", true)) // not read: the pipeline is full
			if n := r.g.tcpConns.Load(); n != 1 {
				t.Fatalf("before the deny: %d TCP and DoT slots are held, want the connection's 1", n)
			}

			rewriteACL(t, r, "access-control: 127.0.0.1/32 deny\n")
			requireHungUp(t, c, "the deny, with its pipeline full")
			eventually(t, "the denied connection's slot to be freed while the decider still holds its queries", func() bool { return r.g.tcpConns.Load() == 0 })
		})
	}
}

func TestDenyEndsOpenDoHConnectionsButNotATrustedFrontEnds(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2), func(t *testing.T) {
			const frontEnd = "127.0.0.6"
			r, m, addr := newDoHRig(t, frontEnd)
			r.autoAnswer(echoAnswer)
			direct := newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: h2})
			front := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2})
			if resp, _ := direct.do(direct.get(dnsParam(buildQuery(t, 0, "direct.example.", true)))); resp.StatusCode != 200 {
				t.Fatalf("before the deny: the direct client got status %d, want 200", resp.StatusCode)
			}
			if resp, _ := front.do(front.get(dnsParam(buildQuery(t, 0, "front.example.", true)), "X-Forwarded-For", "192.0.2.7")); resp.StatusCode != 200 {
				t.Fatalf("before the deny: the front end got status %d, want 200", resp.StatusCode)
			}
			r.nextQuery()
			r.nextQuery()
			if n := r.g.dohConns.n.Load(); n != 2 {
				t.Fatalf("before the deny: %d DoH connection slots held, want 2 (the direct client's and the front end's)", n)
			}

			rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\naccess-control: "+frontEnd+"/32 deny\n")
			deadline := time.Now().Add(watchdog)
			for r.g.dohConns.n.Load() != 1 || dohHeld(r.g, clientAllowed) != 0 {
				if time.Now().After(deadline) {
					t.Fatalf("%s after the deny the gateway holds %d DoH connection slots (%d of them the denied client's), want 1: the front end's alone",
						watchdog, r.g.dohConns.n.Load(), dohHeld(r.g, clientAllowed))
				}
				time.Sleep(time.Millisecond)
			}

			reused := false
			trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
			req := front.get(dnsParam(buildQuery(t, 0, "after.example.", true)), "X-Forwarded-For", "192.0.2.7")
			if resp, _ := front.do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace))); resp.StatusCode != http.StatusOK {
				t.Fatalf("after the deny of its own address the front end got status %d, want 200 for the allowed client it names", resp.StatusCode)
			}
			if !reused {
				t.Fatal("the trusted front end had to connect again: the deny of its own address ended the connection that carries its clients")
			}
			r.nextQuery()
		})
	}
}

func dohHeld(g *gateway, ip string) int { return addrHeld(&g.dohAddrs, ip) }

// A DoQ client that opens no stream and keeps its connection up with PINGs is ended by the deny all the same.
func TestDenyEndsAStreamlessDoQConnectionKeptUpByPings(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{})
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(clientAllowed)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	conn, err := quic.Dial(ctx, udp, net.UDPAddrFromAddrPort(addr), doqConfig(m), &quic.Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("DoQ connect: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	eventually(t, "the connection to be served", func() bool { return r.g.doqConns.n.Load() == 1 && doqHeld(r.g, clientAllowed) == 1 })
	// The deny must find the connection served, past its own check at the start: listed for a later deny to end it
	for deadline := time.Now().Add(watchdog); peersListed(r.g) != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the served DoQ connection was not listed %s after it was admitted (%d listed): a later deny cannot end it", watchdog, peersListed(r.g))
		}
	}

	rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\n")
	select {
	case <-conn.Context().Done():
	case <-time.After(watchdog):
		t.Fatalf("the denied DoQ connection was still up %s after the deny: its PINGs keep it and its slot (%d held)", watchdog, r.g.doqConns.n.Load())
	}
	requireConnClosed(t, conn, rfcDoQRequestCancelled)
	eventually(t, "the denied connection to free its slots", func() bool { return r.g.doqConns.n.Load() == 0 && doqHeld(r.g, clientAllowed) == 0 })
}

// A trusted front end that names the client in a PROXY header opens one connection per client, so the connection is that
// client's: a deny ends it, over HTTP/1.1 and HTTP/2, whether the client is denied when it asks or a reload denies it
// later, as a direct client's connection ends.
func TestDenyEndsTheDoHConnectionWhosePROXYHeaderNamesTheClient(t *testing.T) {
	const frontEnd = "127.0.0.6"
	for _, h2 := range []bool{false, true} {
		t.Run(protoName(h2)+"/denied when it asks", func(t *testing.T) {
			r, m, addr := newDoHRig(t, frontEnd)
			if r.g.tcpIdle <= watchdog {
				t.Fatalf("the gateway's idle limit %v must outlast the wait for the end %v", r.g.tcpIdle, watchdog)
			}
			named := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2, prefix: pp2TCP(clientDenied+":51000", "192.0.2.1:443")})
			if resp, err := named.http.Do(named.get(dnsParam(buildQuery(t, 0, "example.", true)))); err == nil {
				resp.Body.Close()
				t.Fatalf("the denied client the PROXY header names got a response (status %d)", resp.StatusCode)
			}
			eventually(t, "the connection whose PROXY header names the denied client to end", func() bool { return openClients(r.g) == 0 && peersListed(r.g) == 0 })
			r.requireNoOtherQuery()
		})
		t.Run(protoName(h2)+"/denied by a reload", func(t *testing.T) {
			r, m, addr := newDoHRig(t, frontEnd)
			if r.g.tcpIdle <= watchdog {
				t.Fatalf("the gateway's idle limit %v must outlast the wait for the end %v", r.g.tcpIdle, watchdog)
			}
			r.autoAnswer(echoAnswer)
			named := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2, prefix: pp2TCP(clientAllowed+":51000", "192.0.2.1:443")})
			if resp, _ := named.do(named.get(dnsParam(buildQuery(t, 0, "before.example.", true)))); resp.StatusCode != http.StatusOK {
				t.Fatalf("before the deny: the client the PROXY header names got status %d, want 200", resp.StatusCode)
			}
			r.nextQuery()
			if n := openClients(r.g); n != 1 {
				t.Fatalf("before the deny: %d DoH connections open, want 1", n)
			}
			rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\n")
			eventually(t, "the deny to end the connection whose PROXY header names the client", func() bool { return openClients(r.g) == 0 && peersListed(r.g) == 0 })
		})
	}
}

// A trusted front end whose PROXY header names no client (LOCAL) names its clients by X-Forwarded-For: a refused one does
// not end the connection that carries the others.
func TestTrustedFrontEndWithALocalPROXYHeaderKeepsItsConnection(t *testing.T) {
	const frontEnd = "127.0.0.6"
	// A LOCAL header may carry an address block; its source names no client either.
	withAddresses := pp2TCP(clientDenied+":51000", "192.0.2.1:443")
	withAddresses[len(pp2Signature)] = 0x20 // LOCAL
	for _, h2 := range []bool{false, true} {
		for _, local := range []struct {
			name   string
			header []byte
		}{{"no address block", pp2(0, 0x00, nil)}, {"an address block naming a denied client", withAddresses}} {
			t.Run(protoName(h2)+"/"+local.name, func(t *testing.T) {
				r, m, addr := newDoHRig(t, frontEnd)
				r.autoAnswer(echoAnswer)
				front := newDoHClient(t, addr, m, dohOptions{source: frontEnd, h2: h2, prefix: local.header})
				query := buildQuery(t, 0x6666, "example.", true)
				for i := range 3 {
					reused := false
					req := front.get(dnsParam(query), "X-Forwarded-For", clientRefused)
					req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
						GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}))
					resp, body := front.do(req)
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("request %d got status %d, want 200 carrying REFUSED", i+1, resp.StatusCode)
					}
					requireRefused(t, query, body)
					if i > 0 && !reused {
						t.Fatalf("request %d needed a new connection: a client named by X-Forwarded-For ended the one the front end shares", i+1)
					}
				}
				r.requireNoOtherQuery()
			})
		}
	}
}

// The connection whose PROXY header names the client is that client's from its TLS handshake, before it asks anything: a
// client denied already is refused the handshake, and a reload that denies the client ends a connection that has sent
// only the HTTP/2 preface.
func TestDenyEndsTheDoHConnectionWhosePROXYHeaderNamesTheClientBeforeItAsks(t *testing.T) {
	const frontEnd = "127.0.0.6"
	preface := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0) // and an empty SETTINGS frame
	open := func(t *testing.T, addr netip.AddrPort, m tlsMaterial, client string) {
		t.Helper()
		raw := dialRawFrom(t, addr.String(), frontEnd)
		t.Cleanup(func() { _ = raw.Close() })
		if _, err := raw.Write(pp2TCP(client+":51000", "192.0.2.1:443")); err != nil {
			t.Fatal(err)
		}
		c := tls.Client(raw, m.clientConfig("h2"))
		_ = c.SetDeadline(time.Now().Add(watchdog))
		if c.Handshake() == nil {
			_, _ = c.Write(preface)
		}
	}
	for _, c := range []struct {
		name   string
		client string
		reload bool
	}{
		{"denied already", clientDenied, false},
		{"denied by a reload", clientAllowed, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, m, addr := newDoHRig(t, frontEnd)
			if r.g.tcpIdle <= watchdog {
				t.Fatalf("the gateway's idle limit %v must outlast the wait for the end %v", r.g.tcpIdle, watchdog)
			}
			open(t, addr, m, c.client)
			if c.reload {
				eventually(t, "the connection to be served", func() bool { return openClients(r.g) == 1 })
				rewriteACL(t, r, aclMixed+"access-control: "+clientAllowed+"/32 deny\n")
			}
			eventually(t, "the connection whose PROXY header names the denied client to end", func() bool { return openClients(r.g) == 0 && peersListed(r.g) == 0 })
			r.requireNoOtherQuery()
		})
	}
}
