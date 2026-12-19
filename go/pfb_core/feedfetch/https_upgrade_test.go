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
		{"another https host", []string{"http://example.com/1", "https://www.example.com/2"}, []string{sent, none}},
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
			f, feed := proxiedFetcher(t, answer)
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

// With the filter off too many redirects start the whole transfer again, and its first request has the login once more.
func TestATransferStartedAgainSendsTheLoginAgain(t *testing.T) {
	var mu sync.Mutex
	starts, withLogin := 0, 0
	f, feed := proxiedFetcher(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			mu.Lock()
			starts++
			if r.Header.Get("Authorization") != "" {
				withLogin++
			}
			mu.Unlock()
		}
		w.Header().Set("Location", "https://example.com/on")
		w.WriteHeader(http.StatusFound)
	}))
	f.NoFilter = true
	f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://example.com/start", Username: "user", Password: "secret",
		Timeout: 10 * time.Second})
	mu.Lock()
	defer mu.Unlock()
	if starts < 2 || withLogin != starts {
		t.Fatalf("%d of %d transfers started with the login, want every one of at least two", withLogin, starts)
	}
}

// A feed's own header takes the place of the one the download sends by default.
func TestAFeedsHeaderReplacesTheDefaultOne(t *testing.T) {
	var seen http.Header
	u, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		io.WriteString(w, "listed\n")
	})
	f, feed := quickFetcher(t)
	f.UserAgent = "default"
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://feed.example:" + port(t, u) + "/list",
		Headers: []string{"accept: text/plain", "User-Agent: mine"}, Timeout: 10 * time.Second})
	if !res.OK || fmt.Sprint(seen["Accept"], seen["User-Agent"]) != "[text/plain] [mine]" {
		t.Fatalf("result %+v, Accept %q, User-Agent %q; want the feed's own only", res, seen["Accept"], seen["User-Agent"])
	}
}

// proxiedFetcher fetches through a proxy that answers for every http host itself and for every https host as example.com.
func proxiedFetcher(t *testing.T, answer http.Handler) (*feedfetch.Fetcher, feedfetch.Feed) {
	t.Helper()
	site := httptest.NewTLSServer(answer)
	t.Cleanup(site.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			answer.ServeHTTP(w, r)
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
	t.Cleanup(proxy.Close)
	f, feed := quickFetcher(t)
	f.Proxy, _ = url.Parse(proxy.URL)
	f.RootCAs = x509.NewCertPool()
	f.RootCAs.AddCert(site.Certificate())
	return f, feed
}
