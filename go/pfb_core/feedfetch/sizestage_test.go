package feedfetch_test

// Owner decision (2026-11-29): a refused feed writes pfb_validate's reject line again. The PHP download wrote it for a
// transfer over the ceiling with stage=size and the redacted URL as the detail, so the refusal carries both, and the
// feed stage writes the line from them. The redaction keeps scheme, host, port and path and hides the query.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

func TestATransferOverTheCeilingIsASizeRefusalNamingTheRedactedURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		io.WriteString(w, strings.Repeat("x", 64))
	}))
	defer srv.Close()
	f, feed := fetcherFor(t)
	base := "http://feed.example:" + port(t, srv.URL) + "/big"
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: base + "?token=s3cret", Timeout: 10 * time.Second, MaxBytes: 16})
	if res.Reason != "download_too_large" || res.Stage != "size" || res.Detected != base+"?[redacted]" {
		t.Fatalf("the refusal = %+v, want reason download_too_large, stage size, detected %q", res, base+"?[redacted]")
	}
}
