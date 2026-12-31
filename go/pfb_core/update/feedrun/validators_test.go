package feedrun

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
)

// Scenario: what one address said about its list is never asked of another (issue #5692), as a server with an older list than the validators
// would answer that nothing changed.
// Given a feed that was downloaded with validators, when its address changes, then the new one is asked without them and its list is taken;
// when it is checked again, then with those of the new one.
func TestAMovedFeedIsAskedForWithoutTheFormerValidators(t *testing.T) {
	asked := map[string][]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path] = append(asked[r.URL.Path], r.Header.Get("If-None-Match")+r.Header.Get("If-Modified-Since"))
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"`+r.URL.Path+`"`)
		_, _ = w.Write([]byte(map[string]string{"/old": "203.0.113.1\n", "/new": "203.0.113.2\n"}[r.URL.Path]))
	}))
	defer server.Close()
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/old")
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "203.0.113.9\n") // a check of a copy keeps the validators
	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("the first run = %+v, want changed", got)
	}
	feed.Source = testFeed("ipv4", "enabled", "auto", server.URL+"/new").Source
	if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.2\n" {
		t.Errorf("the run at the new address = %+v, the list %q; want the new list", got, parsedList(t, stage, &feed))
	}
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged {
		t.Errorf("the check after it = %+v, want unchanged", got)
	}
	if got := asked["/new"]; len(got) != 2 || got[0] != "" || got[1] != `"/new"` {
		t.Errorf("the new address was asked with the validators %q, want none and then its own", got)
	}
}

// WHEN a forced download is made or fails THEN the validators of the copy before it are gone, so that the next check asks for the whole list:
// beside new bytes they would let a server that has the former list back answer that nothing changed.
func TestAForcedDownloadDropsTheFormerValidators(t *testing.T) {
	for _, down := range []bool{false, true} {
		answer := "203.0.113.1\n"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if answer == "" {
				http.Error(w, "down", http.StatusBadGateway)
				return
			}
			w.Header().Set("ETag", `"`+answer[:len(answer)-1]+`"`)
			_, _ = w.Write([]byte(answer))
		}))
		defer server.Close()
		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", server.URL)
		writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "203.0.113.9\n") // a check of a copy keeps the validators
		etag := filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig.etag")
		if got := runs(stage, feed, "none"); got.Outcome != Changed || !regularExists(etag) {
			t.Fatalf("the first run = %+v, with validators %v", got, regularExists(etag))
		}
		want := Changed
		if answer = "203.0.113.2\n"; down {
			answer, want = "", Failed
		}
		if got := runs(stage, feed, "download"); got.Outcome != want || regularExists(etag) {
			t.Errorf("down %v: the forced download = %+v, with validators %v; want %s and none", down, got, regularExists(etag), want)
		}
	}
}

// WHEN a feed that gets its credential set from the catalog has a weak TLS setting on (issue #6582) THEN its request still wants a valid certificate and TLS 1.2:
// the set's values go to no other server. Without a set, both are what the user asked for.
func TestNoWeakTLSSettingAppliesToACredentialSet(t *testing.T) {
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", "https://feed.example/list")
	feed.SkipCertificateCheck, feed.AllowOldTLS = true, true
	if got, reason := stage.Request(&feed); !got.SkipCertificateCheck || !got.AllowOldTLS || reason != "" {
		t.Errorf("without a set: %+v %q, want both", got, reason)
	}
	feed.Credential, feed.Request = "set", &feedcred.Request{URL: "https://feed.example/list?key=1"}
	if got, reason := stage.Request(&feed); got.SkipCertificateCheck || got.AllowOldTLS || reason != "" {
		t.Errorf("with a set: skip %t, old TLS %t, reason %q; want neither", got.SkipCertificateCheck, got.AllowOldTLS, reason)
	}
}
