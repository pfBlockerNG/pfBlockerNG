package feedstage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A run the Update cancels did not fail the feed: it writes no reject line, though its transfer stopped at a stage that
// would write one (owner, 2026-11-29: the reject line is a refused feed's).
func TestACancelledRunWritesNoRejectLine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte("198.51.100.1\n"))
		w.(http.Flusher).Flush()
		cancel() // the Update is cancelled while the body is short
		<-r.Context().Done()
	}))
	defer srv.Close()
	stage := testStage(t)
	var log, errs strings.Builder
	stage.Log, stage.Errors = &log, &errs
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/feed.txt")
	got := stage.Run(ctx, feed, Change{Verdict: VerdictChanged, Force: "download"})
	if got.Disposition != "failed" || got.Reason != "cancelled" {
		t.Fatalf("Run = %+v, want failed with cancelled", got)
	}
	if strings.Contains(log.String(), "pfb_validate: REJECT") {
		t.Errorf("the main log = %q, want no reject line for a cancelled run", log.String())
	}
}
