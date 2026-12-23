package forward

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

// firstBytes is a listener that adds what each connection sends first, up to one read, to seen.
type firstBytes struct {
	net.Listener
	seen chan string
}

type firstBytesConn struct {
	net.Conn
	once *sync.Once
	seen chan string
}

func (l firstBytes) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	return firstBytesConn{c, new(sync.Once), l.seen}, err
}

func (c firstBytesConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.once.Do(func() { c.seen <- string(b[:n]) })
	return n, err
}

// Scenario (#5759): a DoH server that redirects is not followed: the query is not sent again, above all not without TLS.
func TestADoHRedirectIsNotFollowed(t *testing.T) {
	cert, pool := testCert(t)
	var asked, status atomic.Int32
	var location atomic.Value
	redirect := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.Header().Set("Location", location.Load().(string))
		w.WriteHeader(int(status.Load()))
	})

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 100)
	h2s := &http.Server{Handler: redirect, Protocols: new(http.Protocols)}
	h2s.Protocols.SetHTTP2(true)
	go func() {
		_ = h2s.Serve(tls.NewListener(firstBytes{l, seen}, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}))
	}()
	t.Cleanup(func() { _ = h2s.Close() })

	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() }) // http3.Server.Close leaves it open
	h3s := &http3.Server{Handler: redirect, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	go func() { _ = h3s.Serve(u) }()
	t.Cleanup(func() { _ = h3s.Close() })

	for _, c := range []struct {
		transport Transport
		at        string
		status    int32
		location  string
	}{
		{DoH2, l.Addr().String(), http.StatusTemporaryRedirect, "http://dns.test/dns-query"},
		{DoH2, l.Addr().String(), http.StatusPermanentRedirect, "http://dns.test/dns-query"},
		{DoH2, l.Addr().String(), http.StatusFound, "http://dns.test/dns-query"},
		{DoH2, l.Addr().String(), http.StatusTemporaryRedirect, "https://other.test/dns-query"},
		{DoH3, u.LocalAddr().String(), http.StatusTemporaryRedirect, "https://other.test/dns-query"},
	} {
		asked.Store(0)
		status.Store(c.status)
		location.Store(c.location)
		at := netip.MustParseAddrPort(c.at)
		client := newDoH(Server{Transport: c.transport, Addr: at, Host: "dns.test"}, at, &tls.Config{RootCAs: pool, ServerName: "dns.test"}, watchdog)
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		_, err := client.exchange(ctx, query(t, "secret.example.", dnsmessage.TypeA, false, false))
		cancel()
		client.close()
		if err == nil || !strings.Contains(err.Error(), "HTTP status 30") {
			t.Errorf("%s, %d to %s: error %v; want the HTTP status", c.transport, c.status, c.location, err)
		}
		if n := asked.Load(); n != 1 {
			t.Errorf("%s, %d to %s: the server was asked %d times, want once", c.transport, c.status, c.location, n)
		}
	}
	for len(seen) > 0 {
		if first := <-seen; !strings.HasPrefix(first, "\x16") { // a TLS handshake record
			t.Errorf("sent without TLS: %q", first)
		}
	}
}
