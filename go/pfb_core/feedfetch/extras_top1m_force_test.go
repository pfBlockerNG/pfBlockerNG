package feedfetch_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Feature: a forced download of the TOP1M list (issue #5906)
//
// GIVEN a list downloaded with the validators of its answer, from a source that says "not modified" to them
// WHEN the list is downloaded by force THEN the source is asked without validators and sends the list again
// AND an identical one is not published again, a new one is, and a failed download keeps the list.
func TestAForcedTOP1MDownloadDoesNotAskWhetherTheListChanged(t *testing.T) {
	list, status, conditional := "1,first.example\n", http.StatusOK, 0
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
			conditional++
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.WriteHeader(status)
		w.Write([]byte(list))
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	download := func(force bool) feedfetch.ExtrasResult {
		return extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir, Detect: true, Force: force},
			[]feedfetch.Extra{{Kind: "top1m", URL: "http://tranco-list.eu:" + u.Port() + "/top-1m.csv.zip", Dir: dir,
				Download: "top-1m.csv.zip", File: "top-1m.csv", Provider: "tranco"}})
	}
	check := func(when string, force, ok, changed bool, asked int, want string) {
		t.Helper()
		conditional = 0
		res := download(force)
		got, _ := os.ReadFile(filepath.Join(dir, "top-1m.csv"))
		if res.OK != ok || res.Top1MChanged != changed || conditional != asked || string(got) != want {
			t.Errorf("%s: (ok, changed, conditional requests, list) = (%v, %v, %d, %q), want (%v, %v, %d, %q)", when,
				res.OK, res.Top1MChanged, conditional, got, ok, changed, asked, want)
		}
	}
	check("the first download", false, true, true, 0, "1,first.example\n")
	list = "1,second.example\n"
	check("a scheduled one", false, true, false, 1, "1,first.example\n")
	list = "1,first.example\n"
	check("a forced one of the same list", true, true, false, 0, "1,first.example\n")
	list = "1,second.example\n"
	check("a forced one of a new list", true, true, true, 0, "1,second.example\n")
	status = http.StatusInternalServerError
	check("a forced one that fails", true, false, false, 0, "1,second.example\n")
}
