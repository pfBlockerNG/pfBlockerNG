package feedfetch_test

// The PHP download wrote pfb_validate's reject line for a transfer cut short with stage=fetch and the URL as the detail
// (owner, 2026-11-29: a refused feed writes the reject line again), so the refusal carries both: the URL as the feed
// stores it (#5492).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

func TestATransferCutShortIsAFetchRefusalNamingTheURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte(strings.Repeat("x", 10))) // the server closes the connection 990 bytes short
	}))
	defer srv.Close()
	f, feed := fetcherFor(t)
	base := "http://feed.example:" + port(t, srv.URL) + "/short"
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: base + "?token=s3cret", Timeout: 10 * time.Second})
	if res.Reason != "curl_incomplete" || res.Stage != "fetch" || res.Detected != base+"?token=s3cret" {
		t.Fatalf("the refusal = %+v, want reason curl_incomplete, stage fetch, detected %q", res, base+"?token=s3cret")
	}
}
