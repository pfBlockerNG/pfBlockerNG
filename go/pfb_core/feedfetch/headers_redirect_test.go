package feedfetch_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// A feed's request headers can hold its key under any name (issue #4983), so they reach the feed's origin only: a redirect
// to the same origin keeps them, one to another origin carries none of them.
func TestARequestHeaderReachesTheFeedsOriginOnly(t *testing.T) {
	for _, tc := range []struct {
		name, host, atNext string
	}{
		{"the same origin", "feed.example", "secret"},
		{"another host", "other.example", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			var p string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, fmt.Sprintf("%s key=%q", r.URL.Path, r.Header.Get("Key")))
				mu.Unlock()
				if r.URL.Path == "/start" {
					w.Header().Set("Location", "http://"+tc.host+":"+p+"/next")
					w.WriteHeader(http.StatusFound)
					return
				}
				io.WriteString(w, "listed\n")
			}))
			defer srv.Close()
			p = port(t, srv.URL)

			f, feed := quickFetcher(t)
			res := f.Ingest(context.Background(), feed, feedfetch.Request{
				URL: "http://feed.example:" + p + "/start", Headers: []string{"Key: secret"}, Timeout: 10 * time.Second})
			want := []string{`/start key="secret"`, fmt.Sprintf("/next key=%q", tc.atNext)}
			mu.Lock()
			defer mu.Unlock()
			if !res.OK || published(t, feed) != "listed\n" || fmt.Sprint(seen) != fmt.Sprint(want) {
				t.Fatalf("result %+v, published %q, requests %q, want %q", res, published(t, feed), seen, want)
			}
		})
	}
}
