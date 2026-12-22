package feedstage

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
)

// The reject line of a transfer that breaks or is too large names the URL template as stored, its query too (#5492), never
// the URL with the set's value.
func TestTheRejectLineOfACredentialSetNamesTheTemplate(t *testing.T) {
	for stageName, answer := range map[string]http.HandlerFunc{
		"fetch": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"size":  func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Length", "99999999999999") },
	} {
		t.Run(stageName, func(t *testing.T) {
			srv := httptest.NewServer(answer)
			defer srv.Close()
			stage, feed, _ := localStage(t)
			base := strings.Replace(srv.URL, "127.0.0.1", "feed.example", 1)
			var log strings.Builder
			stage.Log = &log
			feed.Source, feed.Credential = base+"/{key}/list?k={key}", "s"
			feed.Request = &feedcred.Request{URL: base + "/s3cret/list?k=s3cret"}
			if got := run(stage, feed, "download"); got.Disposition != "failed" {
				t.Fatalf("Run = %+v, want failed", got)
			}
			if !strings.Contains(log.String(), " stage="+stageName+" ") || !strings.Contains(log.String(), "detected="+base+"/{key}/list?k={key}\n") ||
				strings.Contains(log.String(), "s3cret") {
				t.Errorf("the log = %q, want the template at the stage %s", log.String(), stageName)
			}
		})
	}
}

// The stage itself refuses to transfer a feed whose set lacks a value.
func TestTheStageRefusesAFeedWithAMissingValue(t *testing.T) {
	stage, feed, _ := localStage(t)
	feed.Credential, feed.Request, feed.Missing = "s", &feedcred.Request{}, []string{"key"}
	if got := run(stage, feed, "download"); got.Disposition != "failed" || got.Reason != "credential_missing" {
		t.Fatalf("Run = %+v, want failed as credential_missing", got)
	}
}
