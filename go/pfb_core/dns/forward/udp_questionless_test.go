package forward

import (
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// headerOnly answers with rcode and no question, as servers do for a query they cannot parse (RFC 1035 4.1.1).
func headerOnly(rcode dnsmessage.RCode, tc bool) answerer {
	return func(q dnsmessage.Message) dnsmessage.Message {
		return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: rcode, Truncated: tc}}
	}
}

// Scenario (#4298): over plain UDP a FORMERR with no question fails over to the next server at once, not after the timeout.
func TestAQuestionlessUDPErrorFailsOverAtOnce(t *testing.T) {
	const timeout = 1500 * time.Millisecond
	bad := newPlainServer(t, headerOnly(dnsmessage.RCodeFormatError, false))
	good := newPlainServer(t, aRecord("192.0.2.50", 60))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: bad.addr}, {Transport: UDP, Addr: good.addr}}, Timeout: timeout},
		newClock(), Seams{})
	start := time.Now()
	m := ask(t, r, query(t, "formerr.example.", dnsmessage.TypeA, false, false))
	if took := time.Since(start); took > timeout/3 || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Errorf("%v with %d answers after %v; want the next server's answer well within the %v timeout", m.RCode, len(m.Answers),
			took, timeout)
	}
}

// Scenario (#4298): a lone UDP server's FORMERR with no question is that server's reply.
func TestALoneServersQuestionlessUDPErrorIsTheReply(t *testing.T) {
	bad := newPlainServer(t, headerOnly(dnsmessage.RCodeFormatError, false))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: bad.addr}}, Timeout: 1500 * time.Millisecond}, newClock(), Seams{})
	if m := ask(t, r, query(t, "formerr.example.", dnsmessage.TypeA, false, false)); m.RCode != dnsmessage.RCodeFormatError {
		t.Errorf("reply %v; want the server's own FORMERR", m.RCode)
	}
}

// Scenario (#4298): a truncated UDP reply with no question is asked again over TCP.
func TestAQuestionlessTruncatedUDPReplyIsAskedAgainOverTCP(t *testing.T) {
	var n atomic.Int32
	tc, a := headerOnly(dnsmessage.RCodeSuccess, true), aRecord("192.0.2.51", 60)
	up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		if n.Add(1) == 1 { // the UDP ask comes first
			return tc(q)
		}
		return a(q)
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, Timeout: 1500 * time.Millisecond}, newClock(), Seams{})
	if m := ask(t, r, query(t, "tc.example.", dnsmessage.TypeA, false, false)); m.Truncated || len(m.Answers) != 1 || up.asked.Load() != 2 {
		t.Errorf("TC %v, %d answers, upstream asked %d times; want the whole answer, asked again over TCP", m.Truncated, len(m.Answers),
			up.asked.Load())
	}
}

// Scenario (#6316): an NXDOMAIN with no question is passed on but not cached: a hit writes the query's question into the reply, over its
// first record here.
func TestAQuestionlessNXDOMAINIsNotCached(t *testing.T) {
	up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		m := rcodeOnly(dnsmessage.RCodeNameError, true, 600, 600)(q)
		m.Questions = nil
		return m
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, newClock(), Seams{})
	for i := range 2 {
		m := ask(t, r, query(t, "gone.example.", dnsmessage.TypeA, false, false))
		if m.RCode != dnsmessage.RCodeNameError || len(m.Authorities) != 1 || m.Authorities[0].Header.Type != dnsmessage.TypeSOA {
			t.Errorf("reply %d is %+v, want the server's NXDOMAIN with its SOA", i+1, m)
		}
	}
}
