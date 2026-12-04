package dns

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http2"
)

// fwdServeDoHAndDoT serves DoH over HTTP/2 to a client that negotiates h2 and DoT to one that negotiates no protocol,
// both on ln, as a resolver offering both on one port does.
func fwdServeDoHAndDoT(t *testing.T, ln net.Listener, serverTLS *tls.Config, doh http.Handler, dot func(q []byte) []byte) {
	conf := serverTLS.Clone()
	conf.NextProtos = []string{"h2"}
	tl := tls.NewListener(ln, conf)
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = tl.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			conn, err := tl.Accept()
			if err != nil {
				return
			}
			context := t.Context()
			stop := func() { _ = conn.Close() }
			wg.Go(func() {
				defer stop()
				go func() { <-context.Done(); stop() }()
				tc := conn.(*tls.Conn)
				if tc.Handshake() != nil {
					return
				}
				if tc.ConnectionState().NegotiatedProtocol == "h2" {
					(&http2.Server{}).ServeConn(tc, &http2.ServeConnOpts{Handler: doh})
					return
				}
				for {
					var size [2]byte
					if _, err := io.ReadFull(tc, size[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(tc, q); err != nil {
						return
					}
					if _, err := tc.Write(fwdFramed(dot)(q)); err != nil {
						return
					}
				}
			})
		}
	})
}

// Each transport of an upstream negotiates its own protocol: once DoH over HTTP/2 has been used, the same upstream's DoT
// still offers no HTTP protocol, so a resolver serving both on one port still answers it as DoT.
func TestFwdDoTOfAnUpstreamStillSpeaksDoTAfterItsDoH(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var dohQueries atomic.Int32
	fwdServeDoHAndDoT(t, ln, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if dohQueries.Add(1) > 1 { // DoH answers the first query only
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(fwdAnswer("192.0.2.1")(q))
	}), fwdAnswer("192.0.2.2"))
	server := fwdLoopbackServer(t, ln.Addr(), fwdDoH2)
	server.transports = []fwdTransport{fwdDoH2, fwdDoT}
	r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
	q := buildQuery(t, 0x9999, "www.example.", true)

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.1" {
		t.Fatalf("first answer = %s, want DoH's 192.0.2.1", got)
	}
	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.2" {
		t.Fatalf("second answer = %s, want DoT's 192.0.2.2 once DoH failed", got)
	}
}
