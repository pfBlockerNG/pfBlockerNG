package feedfetch_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// A site that moves its feed from http to https on the same host still gets the feed's login and headers (issue #4983):
// only the default ports count as the same site, and neither another host nor a later hop back to http gets them. The
// requests go through a proxy, so that the URLs can name the default ports.
func TestTheLoginAndHeadersFollowTheSameHostToHTTPS(t *testing.T) {
	const sent, none = `authorization="Basic dXNlcjpzZWNyZXQ=" key="secret"`, `authorization="" key=""`
	for _, tc := range []struct {
		name string
		urls []string // each redirects to the next
		want []string
	}{
		{"http to https", []string{"http://example.com/1", "https://example.com/2"}, []string{sent, sent}},
		{"and back to http", []string{"http://example.com/1", "https://example.com/2", "http://example.com/3"},
			[]string{sent, sent, none}},
		{"another host", []string{"http://feed.example/1", "https://example.com/2"}, []string{sent, none}},
		{"from another port", []string{"http://example.com:8080/1", "https://example.com/2"}, []string{sent, none}},
		{"to another port", []string{"http://example.com/1", "https://example.com:8443/2"}, []string{sent, none}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, fmt.Sprintf("authorization=%q key=%q", r.Header.Get("Authorization"), r.Header.Get("Key")))
				if len(seen) < len(tc.urls) {
					w.Header().Set("Location", tc.urls[len(seen)])
					w.WriteHeader(http.StatusFound)
					return
				}
				io.WriteString(w, "listed\n")
			})
			site := httptest.NewTLSServer(answer)
			defer site.Close()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					answer(w, r)
					return
				}
				up, err := net.Dial("tcp", site.Listener.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				defer up.Close()
				down, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer down.Close()
				io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
				go io.Copy(up, down)
				io.Copy(down, up)
			}))
			defer proxy.Close()

			f, feed := quickFetcher(t)
			f.Proxy, _ = url.Parse(proxy.URL)
			f.RootCAs = x509.NewCertPool()
			f.RootCAs.AddCert(site.Certificate())
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: tc.urls[0], Username: "user",
				Password: "secret", Headers: []string{"Key: secret"}, Timeout: 10 * time.Second})
			mu.Lock()
			defer mu.Unlock()
			if !res.OK || published(t, feed) != "listed\n" || fmt.Sprint(seen) != fmt.Sprint(tc.want) {
				t.Fatalf("result %+v, published %q\nrequests %q\n    want %q", res, published(t, feed), seen, tc.want)
			}
		})
	}
}
