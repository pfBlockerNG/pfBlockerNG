package forward

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"
)

// serveDoT serves s over DoT on 127.0.0.1 with cert.
func serveDoT(t *testing.T, cert tls.Certificate, s *plainServer) netip.AddrPort {
	t.Helper()
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveStream(c, s)
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// serveDoH2 serves s over DoH on HTTP/2 only, on 127.0.0.1 with cert (nothing answers HTTP/3 there).
func serveDoH2(t *testing.T, cert tls.Certificate, s *plainServer) netip.AddrPort {
	t.Helper()
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		s.asked.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply(*s.a.Load(), body))
	})}
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP2(true)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return netip.MustParseAddrPort(l.Addr().String())
}

// serveDoQ serves s over DoQ on 127.0.0.1 with cert and conf; keepOpen leaves each stream's send side open after the reply.
func serveDoQ(t *testing.T, cert tls.Certificate, s *plainServer, conf *quic.Config, keepOpen bool) netip.AddrPort {
	t.Helper()
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					q, err := readFrame(st)
					if err != nil {
						return
					}
					s.asked.Add(1)
					out := reply(*s.a.Load(), q)
					_, _ = st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
					if !keepOpen {
						_ = st.Close()
					}
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func answers(t *testing.T, r *Router, name string) (dnsmessage.Message, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	out := r.Exchange(ctx, query(t, name, dnsmessage.TypeA, false, false), nil)
	var m dnsmessage.Message
	return m, out != nil && m.Unpack(out) == nil
}

// Scenario (#4298): over DoT, DoH and DoQ a truncated reply, or one with no question, is not final: the next server answers.
func TestATruncatedOrQuestionlessEncryptedReplyIsNotFinal(t *testing.T) {
	cert, pool := testCert(t)
	truncated := func(q dnsmessage.Message) dnsmessage.Message {
		m := aRecord("192.0.2.66", 60)(q)
		m.Truncated = true
		return m
	}
	questionless := func(q dnsmessage.Message) dnsmessage.Message {
		m := aRecord("192.0.2.66", 60)(q)
		m.Questions = nil
		return m
	}
	for name, bad := range map[string]answerer{"truncated": truncated, "no question": questionless} {
		s := &plainServer{}
		s.answer(bad)
		for tname, srv := range map[string]Server{
			"DoT": {Transport: DoT, Addr: serveDoT(t, cert, s), Host: "dns.test"},
			"DoH": {Transport: DoH2, Addr: serveDoH2(t, cert, s), Host: "dns.test"},
			"DoQ": {Transport: DoQ, Addr: serveDoQ(t, cert, s, nil, false), Host: "dns.test"},
		} {
			t.Run(tname+" "+name, func(t *testing.T) {
				good := newPlainServer(t, aRecord("192.0.2.32", 60))
				r := newRouter(t, Config{Servers: []Server{srv, {Transport: UDP, Addr: good.addr}}}, newClock(),
					Seams{TLS: &tls.Config{RootCAs: pool}})
				m, ok := answers(t, r, "tc.example.")
				if !ok || m.Truncated || len(m.Answers) != 1 || netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String() != "192.0.2.32" {
					t.Errorf("reply %+v; want the next server's whole answer, not the %s %s reply", m, tname, name)
				}
			})
		}
	}
}

// Scenario (#4298): a DoQ server that grants no more streams on its connection does not stop DoQ: the next query is asked on a
// new connection.
func TestDoQAsksOnANewConnectionWhenTheServerGrantsNoMoreStreams(t *testing.T) {
	cert, pool := testCert(t)
	s := &plainServer{}
	s.answer(aRecord("192.0.2.33", 60))
	at := serveDoQ(t, cert, s, &quic.Config{MaxIncomingStreams: 1}, true)
	r := newRouter(t, Config{Servers: []Server{{Transport: DoQ, Addr: at, Host: "dns.test"}}}, newClock(),
		Seams{TLS: &tls.Config{RootCAs: pool}})
	for i := range 2 {
		if _, ok := answers(t, r, "credit.example."); !ok {
			t.Fatalf("query %d was not answered once the connection's one stream was used", i+1)
		}
	}
}

// Scenario (#4298): DoH's HTTP/2 does not quietly ask over HTTP/1.1 when the server speaks nothing newer.
func TestDoHOverHTTP2RefusesAnHTTP1Server(t *testing.T) {
	cert, pool := testCert(t)
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		asked.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply(aRecord("192.0.2.34", 60), body))
	}), TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	at := netip.MustParseAddrPort(l.Addr().String())
	c := newDoH(Server{Transport: DoH2, Addr: at, Host: "dns.test"}, at, &tls.Config{RootCAs: pool, ServerName: "dns.test"}, 2*time.Second)
	t.Cleanup(c.close)
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	if out, err := c.exchange(ctx, query(t, "h1.example.", dnsmessage.TypeA, false, false)); err == nil {
		t.Errorf("an HTTP/1.1-only server answered DoH's HTTP/2 (asked %d times): %x", asked.Load(), out)
	}
}

// Scenario (#5346): a DoH body longer than a DNS message can be is refused, not cut and passed on; the longest message is not.
func TestADoHBodyLongerThanADNSMessageIsRefused(t *testing.T) {
	cert, pool := testCert(t)
	s := &plainServer{}
	at := serveDoH2(t, cert, s)
	c := newDoH(Server{Transport: DoH2, Addr: at, Host: "dns.test"}, at, &tls.Config{RootCAs: pool, ServerName: "dns.test"}, watchdog)
	t.Cleanup(c.close)
	for _, size := range []int{65535, 65536, 70000} {
		s.answer(func(q dnsmessage.Message) dnsmessage.Message { // a whole answer of size bytes, padded with unknown records
			m := aRecord("192.0.2.36", 60)(q)
			wire, _ := m.Pack()
			for left := size - len(wire); left > 0; {
				n := min(left, 40000)
				m.Additionals = append(m.Additionals, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.UnknownResource{Type: 65280, Data: make([]byte, n-11)}}) // 11: the record's own header
				left -= n
			}
			return m
		})
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		out, err := c.exchange(ctx, query(t, "long.example.", dnsmessage.TypeA, false, false))
		cancel()
		if size <= 65535 && (err != nil || len(out) != size) {
			t.Errorf("a body of %d bytes: %d bytes, error %v; want it whole", size, len(out), err)
		}
		if size > 65535 && err == nil {
			t.Errorf("a body of %d bytes was passed on as %d bytes; want it refused", size, len(out))
		}
	}
	if n := s.asked.Load(); n != 3 {
		t.Errorf("the server was asked %d times, want 3", n)
	}
}
