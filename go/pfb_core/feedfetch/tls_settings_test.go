package feedfetch_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// tlsServer answers with handler up to the version newest of TLS, and counts its connections.
func tlsServer(t *testing.T, newest uint16, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: newest}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &conns
}

// Scenario (issue #6582): SkipCertificateCheck and AllowOldTLS each do one thing alone. The first takes any certificate and still wants TLS 1.2,
// the second takes TLS 1.0 and still wants a valid certificate. What works does so at the first connection, and what does not is never served.
func TestEachTLSSettingWorksAlone(t *testing.T) {
	for name, server := range map[string]struct {
		newest  uint16
		trusted bool
		skip    bool // the server needs SkipCertificateCheck
		old     bool // the server needs AllowOldTLS
	}{
		"a valid certificate over TLS 1.2":    {newest: tls.VersionTLS12, trusted: true},
		"an unknown certificate over TLS 1.2": {newest: tls.VersionTLS12, skip: true},
		"a valid certificate over TLS 1.1":    {newest: tls.VersionTLS11, trusted: true, old: true},
		"a valid certificate over TLS 1.0":    {newest: tls.VersionTLS10, trusted: true, old: true},
		"an unknown certificate over TLS 1.0": {newest: tls.VersionTLS10, skip: true, old: true},
	} {
		for _, asked := range []feedfetch.Request{{}, {SkipCertificateCheck: true}, {AllowOldTLS: true}, {SkipCertificateCheck: true, AllowOldTLS: true}} {
			srv, conns := tlsServer(t, server.newest, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "tls\n") })
			f, feed := fetcherFor(t)
			if server.trusted {
				f.RootCAs = x509.NewCertPool()
				f.RootCAs.AddCert(srv.Certificate())
			}
			asked.URL, asked.Timeout = "https://example.com:"+port(t, srv.URL)+"/list", 10*time.Second // the name in the test certificate
			res := f.Ingest(context.Background(), feed, asked)
			want := (asked.SkipCertificateCheck || !server.skip) && (asked.AllowOldTLS || !server.old)
			if wantConns := map[bool]int32{true: 1, false: 3}[want]; res.OK != want || conns.Load() != wantConns {
				t.Errorf("%s, skip %t, old TLS %t: %+v after %d connections, want OK %t after %d", name, asked.SkipCertificateCheck, asked.AllowOldTLS,
					res, conns.Load(), want, wantConns)
			}
		}
	}
}

// Scenario (issue #6582): an HTTPS proxy needs a valid certificate and TLS 1.2 whatever the settings of the feed, or it would get the proxy's login unchecked.
func TestNoTLSSettingAppliesToTheProxy(t *testing.T) {
	origin, _ := tlsServer(t, tls.VersionTLS11, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "tls\n") }) // which the settings of the feed allow
	for name, proxy := range map[string]struct {
		newest      uint16
		trusted, ok bool
	}{
		"a valid certificate over TLS 1.2":    {tls.VersionTLS12, true, true},
		"an unknown certificate over TLS 1.2": {tls.VersionTLS12, false, false},
		"a valid certificate over TLS 1.1":    {tls.VersionTLS11, true, false},
	} {
		for _, target := range []string{"http://feed.example/list", "https://feed.example/list"} {
			var logins atomic.Int32
			srv, _ := tlsServer(t, proxy.newest, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Proxy-Authorization") != "" {
					logins.Add(1)
				}
				if r.Method != http.MethodConnect {
					io.WriteString(w, "tls\n")
					return
				}
				to, err := net.Dial("tcp", origin.Listener.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				defer to.Close()
				from, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer from.Close()
				io.WriteString(from, "HTTP/1.1 200 OK\r\n\r\n")
				go io.Copy(to, from)
				io.Copy(from, to)
			})
			f, feed := fetcherFor(t)
			if proxy.trusted {
				f.RootCAs = x509.NewCertPool()
				f.RootCAs.AddCert(srv.Certificate())
			}
			f.Proxy, _ = url.Parse(srv.URL)
			f.Proxy.User = url.UserPassword("puser", "ppass")
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: target, Timeout: 10 * time.Second, SkipCertificateCheck: true, AllowOldTLS: true})
			if res.OK != proxy.ok || (logins.Load() > 0) != proxy.ok {
				t.Errorf("%s by a proxy with %s: %+v, and the proxy got its login %d times, want OK %t", target, name, res, logins.Load(), proxy.ok)
			}
			if f.Proxy.Scheme != "https" {
				t.Errorf("the next request goes to the proxy over %s", f.Proxy.Scheme)
			}
		}
	}
}

// Scenario (issue #6582): an HTTPS proxy whose host has letters beyond ASCII is asked for the certificate of the name that DNS has for it.
func TestAnHTTPSProxyIsNamedAsInDNS(t *testing.T) {
	var name atomic.Value
	srv, _ := tlsServer(t, tls.VersionTLS12, func(http.ResponseWriter, *http.Request) {})
	srv.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		name.Store(hello.ServerName)
		return nil, nil
	}
	f, feed := fetcherFor(t)
	f.Proxy = &url.URL{Scheme: "https", Host: "pröxy.example:" + port(t, srv.URL)}
	f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://feed.example/list", Timeout: 10 * time.Second, BindAddr: netip.MustParseAddr("127.0.0.1")})
	if got := name.Load(); got != "xn--prxy-6qa.example" {
		t.Errorf("the proxy is asked for the certificate of %v, want xn--prxy-6qa.example", got)
	}
}

// Scenario (issue #6582): both settings hold for the servers that a feed redirects to.
func TestTheTLSSettingsHoldAfterARedirect(t *testing.T) {
	end, _ := tlsServer(t, tls.VersionTLS10, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "tls\n") })
	start, _ := tlsServer(t, tls.VersionTLS12, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://feed.example:"+port(t, end.URL)+"/list", http.StatusFound)
	})
	for _, old := range []bool{true, false} {
		f, feed := fetcherFor(t)
		res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "https://feed.example:" + port(t, start.URL) + "/", Timeout: 10 * time.Second,
			SkipCertificateCheck: true, AllowOldTLS: old})
		if res.OK != old {
			t.Errorf("old TLS %t: %+v, want OK %t", old, res, old)
		}
	}
}
