package feedrun

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/output"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// hostURL turns an httptest server URL (http://127.0.0.1:<port>) into one naming host, which testStage's resolver maps to loopback.
func hostURL(srvURL, host, path string) string {
	return strings.Replace(srvURL, "127.0.0.1", host, 1) + path
}

// GIVEN a feed with url and three mirrors where url returns 404, mirror1 returns 503, and mirror2 serves a list
// WHEN the feed runs THEN Core tries them in order, stops at mirror2 without asking mirror3, publishes mirror2's list,
// records mirror2 in .orig.src, and writes one update-log line naming the failed addresses, their reasons, and mirror2 (#6713).
func TestMirrorsOrderAndLog(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	record := func(name string) { mu.Lock(); asked = append(asked, name); mu.Unlock() }

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r.URL.Path)
		switch r.URL.Path {
		case "/primary":
			http.Error(w, "gone", http.StatusNotFound)
		case "/m1":
			http.Error(w, "busy", http.StatusServiceUnavailable)
		case "/m2":
			_, _ = w.Write([]byte("203.0.113.2\n"))
		case "/m3":
			_, _ = w.Write([]byte("203.0.113.3\n"))
		}
	}))
	defer srv.Close()

	stage := testStage(t)
	var updateLog, errLog strings.Builder
	stage.Log, stage.Errors = &updateLog, &errLog

	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{
		hostURL(srv.URL, "feed.example", "/m1"),
		hostURL(srv.URL, "feed.example", "/m2"),
		hostURL(srv.URL, "feed.example", "/m3"),
	}

	got := runs(stage, feed, "none")
	if got.Outcome != Changed || !got.Answered {
		t.Fatalf("run = %+v, want changed and answered", got)
	}
	if !slices.Equal(asked, []string{"/primary", "/m1", "/m2"}) {
		t.Errorf("request order = %v, want [/primary /m1 /m2]", asked)
	}
	if list := parsedList(t, stage, &feed); list != "203.0.113.2\n" {
		t.Errorf("parsed list = %q, want mirror2's 203.0.113.2", list)
	}
	if stage.OfAnotherSource(&feed) {
		t.Error("OfAnotherSource = true after mirror2 answered, want false")
	}
	if errLog.Len() != 0 {
		t.Errorf("error log = %q, want empty when a mirror answered", errLog.String())
	}
	logLine := strings.TrimSpace(updateLog.String())
	if strings.Count(logLine, "\n") != 0 {
		t.Errorf("update log has multiple lines, want one:\n%s", logLine)
	}
	for _, want := range []string{feed.Source, "404 Not Found", feed.Mirrors[0], "503 Service Unavailable", feed.Mirrors[1]} {
		if !strings.Contains(logLine, want) {
			t.Errorf("update log = %q, want it to contain %q", logLine, want)
		}
	}
}

// GIVEN each kind of download failure (no connection, HTTP 404, refused address, HTML web page)
// WHEN url fails THEN Core falls back to the mirror; WHEN url returns valid text with no usable entry THEN Core does not try the mirror (#6713).
func TestMirrorsEachFailureKindAndEmptyListStops(t *testing.T) {
	mirrorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42\n"))
	}))
	defer mirrorSrv.Close()
	mirrorURL := hostURL(mirrorSrv.URL, "mirror.example", "/list")

	t.Run("no connection", func(t *testing.T) {
		dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		deadURL := dead.URL
		dead.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", deadURL+"/list")
		feed.Mirrors = []string{mirrorURL}
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.42\n" {
			t.Fatalf("run = %+v, list = %q; want mirror list", got, parsedList(t, stage, &feed))
		}
	})

	t.Run("status 404", func(t *testing.T) {
		notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "missing", http.StatusNotFound)
		}))
		defer notFound.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", notFound.URL+"/list")
		feed.Mirrors = []string{mirrorURL}
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.42\n" {
			t.Fatalf("run = %+v; want 404 fallback to mirror", got)
		}
	})

	t.Run("over the size limit", func(t *testing.T) {
		huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "99999999999999")
		}))
		defer huge.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", huge.URL+"/list")
		feed.Mirrors = []string{mirrorURL}
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.42\n" {
			t.Fatalf("run = %+v; want fallback to the mirror", got)
		}
	})

	t.Run("refused internal primary", func(t *testing.T) {
		stage := testStage(t)
		stage.Fetcher.Policy.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "internal.example" {
				return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		feed := testFeed("ipv4", "enabled", "auto", "http://internal.example/list")
		feed.Source = "http://internal.example/list"
		feed.Mirrors = []string{mirrorURL}
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.42\n" {
			t.Fatalf("run = %+v; want refused-host fallback to mirror", got)
		}
	})

	t.Run("web page content with ConverterScripts on check does not leak probe body", func(t *testing.T) {
		htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body><h1>Suspended</h1></body></html>\n"))
		}))
		defer htmlSrv.Close()

		stage := testStage(t)
		stage.ConverterScripts = true
		var errLog strings.Builder
		stage.Errors = &errLog
		feed := testFeed("ipv4", "enabled", "auto", htmlSrv.URL+"/list")
		feed.Mirrors = []string{mirrorURL}
		// Seed a prior copy so Check runs Probe then Ingest on the HTML primary.
		writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.42\n" {
			t.Fatalf("run = %+v; want HTML rejection fallback to mirror without publishing HTML probe body", got)
		}
		if errLog.Len() != 0 {
			t.Errorf("error log = %q, want empty: the mirror answered", errLog.String())
		}
	})

	t.Run("binary content refused by ingest on check does not leak probe body", func(t *testing.T) {
		binSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("%PDF-1.4\nnot a list\n"))
		}))
		defer binSrv.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", binSrv.URL+"/list")
		feed.Mirrors = []string{mirrorURL}
		writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.42\n" {
			t.Fatalf("run = %+v; want PDF rejection fallback to mirror without publishing PDF probe body", got)
		}
	})

	t.Run("no usable entry stops without trying mirror", func(t *testing.T) {
		var mirrorHits atomic.Int32
		unusedMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mirrorHits.Add(1)
			_, _ = w.Write([]byte("203.0.113.99\n"))
		}))
		defer unusedMirror.Close()

		emptyList := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not an ip address\nstill nothing usable\n"))
		}))
		defer emptyList.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", emptyList.URL+"/list")
		feed.Mirrors = []string{hostURL(unusedMirror.URL, "mirror.example", "/list")}
		got := runs(stage, feed, "none")
		if got.Outcome != Failed || got.Stage != "parse" || got.Reason != "no_usable_entry" {
			t.Fatalf("run = %+v, want failed/parse/no_usable_entry", got)
		}
		if mirrorHits.Load() != 0 {
			t.Errorf("mirror was asked %d times after no_usable_entry, want 0", mirrorHits.Load())
		}
	})
}

// GIVEN a feed whose saved copy came from a mirror with an ETag
// WHEN url fails (404 or HTML rejection) on subsequent checks
// THEN url is not sent the mirror's validators, and the mirror keeps its conditional request and answers 304 Not Modified (#6713).
func TestMirrorNotModifiedWhileURLFails(t *testing.T) {
	primaryMode := "404"
	var primaryCond, mirrorCond []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inm := r.Header.Get("If-None-Match")
		switch r.URL.Path {
		case "/primary":
			primaryCond = append(primaryCond, inm)
			if primaryMode == "html" {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<!DOCTYPE html><html><body>down</body></html>"))
				return
			}
			http.Error(w, "gone", http.StatusNotFound)
		case "/mirror":
			mirrorCond = append(mirrorCond, inm)
			if inm == `"m-v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"m-v1"`)
			_, _ = w.Write([]byte("203.0.113.10\n"))
		}
	}))
	defer srv.Close()

	stage := testStage(t)
	stage.Fetcher.Sanity = true
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.9\n")

	if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.10\n" {
		t.Fatalf("first run = %+v", got)
	}
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
		t.Fatalf("second run (url 404, mirror 304) = %+v, want unchanged and answered", got)
	}
	// Now primary returns HTML (fails during parse with ConverterScripts) — must keep saved copy and mirror's 304 without publishing HTML.
	stage.ConverterScripts = true
	stage.Fetcher.Sanity = false
	primaryMode = "html"
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
		t.Fatalf("third run (url HTML with ConverterScripts, mirror 304) = %+v, want unchanged and answered", got)
	}
	if orig := readFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig")); orig != "203.0.113.10\n" {
		t.Errorf("saved .orig = %q after HTML primary + mirror 304, want mirror's copy untouched", orig)
	}
	if list := parsedList(t, stage, &feed); list != "203.0.113.10\n" {
		t.Errorf("parsed list = %q after HTML primary + mirror 304, want 203.0.113.10", list)
	}
	if !slices.Equal(primaryCond, []string{"", "", ""}) {
		t.Errorf("primary If-None-Match headers = %q, want none on every check", primaryCond)
	}
	if !slices.Equal(mirrorCond, []string{"", `"m-v1"`, `"m-v1"`}) {
		t.Errorf("mirror If-None-Match headers = %q, want [\"\" \"\\\"m-v1\\\"\" \"\\\"m-v1\\\"\"]", mirrorCond)
	}
}

// GIVEN a saved copy from url with an ETag
// WHEN url fails and a mirror serves another build (or the same bytes without an ETag)
// THEN the mirror gets no conditional request from url, the new build or checksum decides, and stale validators never leak (#6713).
func TestMirrorWithAnotherBuildAndSameBytesWithoutETag(t *testing.T) {
	t.Run("another build", func(t *testing.T) {
		primaryDown := false
		var mirrorCond []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/primary":
				if primaryDown {
					http.Error(w, "down", http.StatusNotFound)
					return
				}
				w.Header().Set("ETag", `"u-v1"`)
				_, _ = w.Write([]byte("203.0.113.1\n"))
			case "/mirror":
				inm := r.Header.Get("If-None-Match")
				mirrorCond = append(mirrorCond, inm)
				if inm == `"m-v2"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("ETag", `"m-v2"`)
				_, _ = w.Write([]byte("203.0.113.2\n"))
			}
		}))
		defer srv.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
		writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")

		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.1\n" {
			t.Fatalf("primary run = %+v", got)
		}
		primaryDown = true
		if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.2\n" {
			t.Fatalf("mirror build run = %+v, list = %q", got, parsedList(t, stage, &feed))
		}
		if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
			t.Fatalf("mirror 304 run = %+v, want unchanged", got)
		}
		if !slices.Equal(mirrorCond, []string{"", `"m-v2"`}) {
			t.Errorf("mirror If-None-Match = %q, want none then its own", mirrorCond)
		}
	})

	t.Run("same bytes without ETag drops url validator", func(t *testing.T) {
		primaryDown := false
		var mirrorCond []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/primary":
				if primaryDown {
					http.Error(w, "down", http.StatusNotFound)
					return
				}
				w.Header().Set("ETag", `"u-only"`)
				_, _ = w.Write([]byte("203.0.113.1\n"))
			case "/mirror":
				mirrorCond = append(mirrorCond, r.Header.Get("If-None-Match"))
				_, _ = w.Write([]byte("203.0.113.1\n"))
			}
		}))
		defer srv.Close()

		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
		writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")

		if got := runs(stage, feed, "none"); got.Outcome != Changed {
			t.Fatalf("primary run = %+v", got)
		}
		primaryDown = true
		if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
			t.Fatalf("mirror same-bytes run = %+v, want unchanged via checksum", got)
		}
		if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
			t.Fatalf("second mirror run = %+v, want unchanged", got)
		}
		if !slices.Equal(mirrorCond, []string{"", ""}) {
			t.Errorf("mirror If-None-Match = %q, want none on both checks (no leaked url ETag)", mirrorCond)
		}
	})
}

// GIVEN a feed whose last copy came from a mirror
// WHEN url recovers THEN the next check starts at url again without the mirror's validators, does not ask the mirror,
// and logs no mirror fallback (#6713).
func TestReturnToURLStartsAtPrimaryAgain(t *testing.T) {
	primaryDown := true
	var primaryCond []string
	var mirrorHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary":
			inm := r.Header.Get("If-None-Match")
			primaryCond = append(primaryCond, inm)
			if primaryDown {
				http.Error(w, "down", http.StatusNotFound)
				return
			}
			if inm == `"u-back"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"u-back"`)
			_, _ = w.Write([]byte("203.0.113.1\n"))
		case "/mirror":
			mirrorHits.Add(1)
			w.Header().Set("ETag", `"m-old"`)
			_, _ = w.Write([]byte("203.0.113.1\n"))
		}
	}))
	defer srv.Close()

	stage := testStage(t)
	var updateLog strings.Builder
	stage.Log = &updateLog
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")

	if got := runs(stage, feed, "none"); got.Outcome != Changed || mirrorHits.Load() != 1 {
		t.Fatalf("mirror run = %+v, mirror hits = %d", got, mirrorHits.Load())
	}
	updateLog.Reset()
	primaryDown = false
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
		t.Fatalf("primary recovery run = %+v, want unchanged", got)
	}
	if mirrorHits.Load() != 1 {
		t.Errorf("mirror was asked again after primary recovered: %d hits", mirrorHits.Load())
	}
	if updateLog.Len() != 0 {
		t.Errorf("update log on primary recovery = %q, want empty", updateLog.String())
	}
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
		t.Fatalf("primary 304 run = %+v, want unchanged", got)
	}
	if !slices.Equal(primaryCond, []string{"", "", `"u-back"`}) {
		t.Errorf("primary If-None-Match = %q, want [\"\" \"\" \"\\\"u-back\\\"\"]", primaryCond)
	}
}

// GIVEN a feed with a good saved copy where url and all mirrors fail
// WHEN checked THEN the run fails with url's reason, keeps the last good copy and validators, and logs the reason of each address (#6713).
func TestAllAddressesFailLogsEachAndKeepsLastGood(t *testing.T) {
	failAll := false
	var primaryCond []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary":
			inm := r.Header.Get("If-None-Match")
			primaryCond = append(primaryCond, inm)
			if failAll {
				http.Error(w, "missing", http.StatusNotFound)
				return
			}
			if inm == `"u-good"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"u-good"`)
			_, _ = w.Write([]byte("203.0.113.7\n"))
		case "/m1":
			http.Error(w, "busy", http.StatusServiceUnavailable)
		case "/m2":
			http.Error(w, "err", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	stage := testStage(t)
	var updateLog, errLog strings.Builder
	stage.Log, stage.Errors = &updateLog, &errLog
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{
		hostURL(srv.URL, "feed.example", "/m1"),
		hostURL(srv.URL, "feed.example", "/m2"),
	}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")

	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("seed run = %+v", got)
	}
	failAll = true
	got := runs(stage, feed, "none")
	if got.Outcome != Failed || got.Reason != "404 Not Found" {
		t.Fatalf("all-fail run = %+v, want failed with url's 404 Not Found", got)
	}
	if list := parsedList(t, stage, &feed); list != "203.0.113.7\n" {
		t.Errorf("parsed list = %q, want last good copy kept", list)
	}
	for name, out := range map[string]string{"update log": updateLog.String(), "error log": errLog.String()} {
		for _, want := range []string{feed.Source, "404 Not Found", feed.Mirrors[0], "503 Service Unavailable", feed.Mirrors[1], "500 Internal Server Error"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s = %q, want %q", name, out, want)
			}
		}
	}
	// Primary recovers: its validators were not lost when all probes failed.
	failAll = false
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
		t.Fatalf("recovery run = %+v, want unchanged via 304", got)
	}
	if !slices.Equal(primaryCond, []string{"", `"u-good"`, `"u-good"`}) {
		t.Errorf("primary If-None-Match = %q, want validator preserved across all-probe failure", primaryCond)
	}
}

// GIVEN a mirror that resolves to an internal non-permitted address
// WHEN url fails THEN the internal mirror is refused without dialing and the next valid mirror answers (#6713).
func TestMirrorAtInternalAddressIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("203.0.113.88\n"))
	}))
	defer srv.Close()

	stage := testStage(t)
	var updateLog strings.Builder
	stage.Log = &updateLog
	stage.Fetcher.Policy.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "internal.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{"http://internal.example/secret", hostURL(srv.URL, "good.example", "/ok")}
	got := runs(stage, feed, "none")
	if got.Outcome != Changed || parsedList(t, stage, &feed) != "203.0.113.88\n" {
		t.Fatalf("run = %+v, list = %q; want internal mirror refused and next mirror used", got, parsedList(t, stage, &feed))
	}
	if log := updateLog.String(); !strings.Contains(log, "internal.example/secret: feed host resolves to a non-permitted address") || !strings.Contains(log, "good.example") {
		t.Errorf("update log = %q, want the refusal of the internal mirror and the winning mirror", log)
	}

	// When the internal mirror is the only mirror, all fail and the list stays untouched.
	stage2 := testStage(t)
	feed2 := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed2.Mirrors = []string{"http://internal.example/secret"}
	stage2.Fetcher.Policy.Resolve = stage.Fetcher.Policy.Resolve
	if got := runs(stage2, feed2, "none"); got.Outcome != Failed {
		t.Fatalf("only internal mirror = %+v, want failed", got)
	}
}

// GIVEN a cancelled Update context during url's request
// WHEN the run cancels THEN Core tries no mirror and touches no fail marker (#6713).
func TestCancelledUpdateTriesNoFurtherMirror(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mirrorHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mirror" {
			mirrorHits.Add(1)
			_, _ = w.Write([]byte("203.0.113.5\n"))
			return
		}
		cancel()
		<-r.Context().Done()
	}))
	defer srv.Close()

	stage := testStage(t)
	stage.Fetcher.Sanity = true
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
	got := stage.Run(ctx, &feed, Job{Ask: Anew})
	if got.Outcome != Failed || got.Reason != "cancelled" {
		t.Fatalf("run = %+v, want failed/cancelled", got)
	}
	if mirrorHits.Load() != 0 {
		t.Errorf("mirror was asked %d times after cancellation, want 0", mirrorHits.Load())
	}
	if regularExists(filepath.Join(stage.Dirs["ipv4"], feed.Stem+failMark)) {
		t.Error("fail marker created on cancelled run")
	}

	// Cancel during probe (Check with a saved copy) also asks no mirror.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	var probeMirrorHits atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mirror" {
			probeMirrorHits.Add(1)
			_, _ = w.Write([]byte("203.0.113.5\n"))
			return
		}
		cancel2()
		<-r.Context().Done()
	}))
	defer srv2.Close()

	stage2 := testStage(t)
	feed2 := testFeed("ipv4", "enabled", "auto", srv2.URL+"/primary")
	feed2.Mirrors = []string{hostURL(srv2.URL, "feed.example", "/mirror")}
	writeFile(t, filepath.Join(stage2.Dirs["ipv4"], feed2.Stem+".orig"), "198.51.100.1\n")
	got2 := stage2.Run(ctx2, &feed2, Job{Ask: Check})
	if got2.Outcome != Failed || got2.Stage != "probe" || got2.Reason != "cancelled" {
		t.Fatalf("cancelled probe = %+v, want failed/probe/cancelled", got2)
	}
	if probeMirrorHits.Load() != 0 {
		t.Errorf("mirror was asked %d times after probe cancellation, want 0", probeMirrorHits.Load())
	}
}

// GIVEN a feed whose saved copy came from a mirror
// WHEN that mirror stays in Mirrors THEN OfAnotherSource is false; WHEN that mirror is removed THEN OfAnotherSource is true (#6713).
func TestOfAnotherSourceRecognizesMirrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("203.0.113.1\n"))
	}))
	defer srv.Close()

	stage := testStage(t)
	stage.Fetcher.Sanity = true
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("run = %+v", got)
	}
	if stage.OfAnotherSource(&feed) {
		t.Error("OfAnotherSource = true while mirror is still configured, want false")
	}
	other := feed
	other.Mirrors = []string{hostURL(srv.URL, "feed.example", "/different")}
	if !stage.OfAnotherSource(&other) {
		t.Error("OfAnotherSource = false after answering mirror was removed, want true")
	}
	var unused feedset.List = feed
	unused.AllowOldTLS = true
	if !stage.OfAnotherSource(&unused) {
		t.Error("OfAnotherSource = false after TLS setting changed, want true")
	}
}

// GIVEN a feed whose saved copy came from an older address with an ETag (OfAnotherSource)
// WHEN the new address fails at probe THEN the stored validators stay as before (#6713).
func TestFailedProbeKeepsValidators(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			w.Header().Set("ETag", `"old-v1"`)
			_, _ = w.Write([]byte("203.0.113.1\n"))
		case "/new-404":
			http.Error(w, "gone", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Moved feed (OfAnotherSource) failing at probe keeps its stored validators untouched.
	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/old")
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")
	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("seed run = %+v", got)
	}
	etagPath := filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig.etag")
	if !regularExists(etagPath) {
		t.Fatalf("expected %s after seed run", etagPath)
	}
	feed.Source = hostURL(srv.URL, "feed.example", "/new-404")
	if got := runs(stage, feed, "none"); got.Outcome != Failed || got.Stage != "probe" {
		t.Fatalf("moved feed probe failure = %+v, want failed/probe", got)
	}
	if !regularExists(etagPath) {
		t.Errorf("failed probe on moved feed removed %s, want validators kept", etagPath)
	}
}

// GIVEN a feed whose url serves HTML (converter_script_needed) and every mirror fails
// WHEN run THEN SourceChanged and Answered match the same feed without mirrors, and an earlier .fail mark is cleared (#6713).
func TestHTMLAndAllMirrorsFailMatchesNoMirrorAndClearsFailMark(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body><h1>Down</h1></body></html>\n"))
			return
		}
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	t.Run("2a SourceChanged and Answered match without mirrors", func(t *testing.T) {
		plainStage := testStage(t)
		plainStage.ConverterScripts = true
		plain := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		want := runs(plainStage, plain, "none")
		if want.Outcome != Failed || want.Reason != "converter_script_needed" || !want.SourceChanged || !want.Answered {
			t.Fatalf("without mirrors = %+v, want failed/converter_script_needed with SourceChanged=true Answered=true", want)
		}

		mirrorStage := testStage(t)
		mirrorStage.ConverterScripts = true
		mirrored := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		mirrored.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
		got := runs(mirrorStage, mirrored, "none")
		if got.Outcome != want.Outcome || got.Stage != want.Stage || got.Reason != want.Reason ||
			got.SourceChanged != want.SourceChanged || got.Answered != want.Answered || got.NotPlainText != want.NotPlainText {
			t.Errorf("with mirrors = %+v, want same fields as without mirrors %+v", got, want)
		}
	})

	t.Run("2b clears earlier .fail mark as without mirrors", func(t *testing.T) {
		mirrorStage := testStage(t)
		mirrorStage.ConverterScripts = true
		mirrored := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		mirrored.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
		failPath := filepath.Join(mirrorStage.Dirs["ipv4"], mirrored.Stem+failMark)
		writeFile(t, failPath, "")
		if !mirrorStage.ToRetry(&mirrored) {
			t.Fatalf("expected %s before run", failPath)
		}
		got := runs(mirrorStage, mirrored, "none")
		if got.Outcome != Failed || got.Reason != "converter_script_needed" {
			t.Fatalf("run = %+v, want failed/converter_script_needed", got)
		}
		if mirrorStage.ToRetry(&mirrored) {
			t.Errorf("%s stayed after url answered with HTML, want .fail cleared as without mirrors", failPath)
		}
	})

	t.Run("2a consequence: changed ReservedFilter reparses saved copy as without mirrors", func(t *testing.T) {
		seedHTML := false
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/primary" {
				if seedHTML {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte("<!DOCTYPE html><html><body><h1>Down</h1></body></html>\n"))
					return
				}
				_, _ = w.Write([]byte("1.1.1.1\n10.0.0.5\n"))
				return
			}
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}))
		defer srv2.Close()

		plainStage := testStage(t)
		plainStage.ConverterScripts = true
		plain := testFeed("ipv4", "enabled", "auto", srv2.URL+"/primary")
		if got := runs(plainStage, plain, "none"); got.Outcome != Changed {
			t.Fatalf("plain seed = %+v", got)
		}

		mirrorStage := testStage(t)
		mirrorStage.ConverterScripts = true
		mirrored := testFeed("ipv4", "enabled", "auto", srv2.URL+"/primary")
		mirrored.Mirrors = []string{hostURL(srv2.URL, "feed.example", "/mirror")}
		if got := runs(mirrorStage, mirrored, "none"); got.Outcome != Changed {
			t.Fatalf("mirror seed = %+v", got)
		}

		seedHTML = true
		plainStage.ReservedFilter = true
		mirrorStage.ReservedFilter = true
		want := runs(plainStage, plain, "none")
		got := runs(mirrorStage, mirrored, "none")
		if !want.Followed {
			t.Fatalf("without mirrors = %+v, want Followed=true", want)
		}
		if got.Outcome != want.Outcome || got.Stage != want.Stage || got.Reason != want.Reason ||
			got.SourceChanged != want.SourceChanged || got.Answered != want.Answered || got.Followed != want.Followed || got.Detail != want.Detail {
			t.Errorf("with mirrors = %+v, want same as without mirrors %+v", got, want)
		}
		if list, wantList := parsedList(t, mirrorStage, &mirrored), parsedList(t, plainStage, &plain); list != wantList {
			t.Errorf("parsed list = %q, want %q", list, wantList)
		}
	})
}

// GIVEN a DNSBL feed whose url serves a CSV needing a converter script and whose mirror serves a plain domain list
// WHEN run THEN Core tries the mirror and publishes its list (#6713).
func TestDNSBLCSVMirrorFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" {
			_, _ = w.Write([]byte("phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n1,http://a.example/x,http://d.example/1,t,yes,t,yes,Other\n"))
			return
		}
		_, _ = w.Write([]byte("bad.example\n"))
	}))
	defer srv.Close()

	stage := testStage(t)
	feed := testFeed("dnsbl", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
	got := runs(stage, feed, "none")
	if got.Outcome != Changed || !got.Answered {
		t.Fatalf("DNSBL CSV fallback = %+v, want changed and answered via mirror", got)
	}
	if !strings.Contains(readFile(t, filepath.Join(stage.Dirs["dnsbl"], feed.Stem+".parsed.ndjson")), "bad.example") {
		t.Errorf("parsed DNSBL list missing mirror domain bad.example")
	}
}

// GIVEN an ET IQRisk feed whose saved copy and .raw came from its mirror
// WHEN url serves a PDF and the mirror answers 304 THEN .raw stays intact (#6713).
func TestETIQRiskMirror304KeepsRawAfterPrimaryPDF(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("192.0.2.10,1,127\n198.51.100.40,15,2\n"))
	_ = zw.Close()

	primaryPDF := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary/iprepdata.txt.gz":
			if primaryPDF {
				_, _ = w.Write([]byte("%PDF-1.4\nnot a list\n"))
				return
			}
			http.Error(w, "gone", http.StatusNotFound)
		case "/mirror/iprepdata.txt.gz":
			if r.Header.Get("If-None-Match") == `"et-v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"et-v1"`)
			_, _ = w.Write(gz.Bytes())
		}
	}))
	defer srv.Close()

	stage := testStage(t)
	stage.Fetcher.ETDir = t.TempDir()
	stage.Fetcher.ETBlock = []string{"ET_Cnc"}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary/iprepdata.txt.gz")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror/iprepdata.txt.gz")}
	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("seed run = %+v, want changed", got)
	}
	rawPath := filepath.Join(stage.Dirs["ipv4"], feed.Stem+".raw")
	if !regularExists(rawPath) {
		t.Fatalf("expected %s after seed run", rawPath)
	}

	primaryPDF = true
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged || !got.Answered {
		t.Fatalf("second run = %+v, want unchanged via mirror 304", got)
	}
	if !regularExists(rawPath) {
		t.Errorf("%s disappeared after primary PDF + mirror 304, want .raw kept", rawPath)
	}
}

// GIVEN an ET IQRisk feed whose address fails and a mirror that has the list under another name
// WHEN the mirror answers THEN only the selected category is listed, as with the feed's own address, and a later parse finds the others (#6713).
func TestAMirrorOfAnETIQRiskFeedIsSplitWhateverItsName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/reputation.csv" {
			_, _ = w.Write([]byte("192.0.2.10,1,127\n198.51.100.40,15,127\n"))
			return
		}
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer srv.Close()
	stage := testStage(t)
	stage.Fetcher.ETDir = t.TempDir()
	stage.Fetcher.ETBlock = []string{"ET_Cnc"}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/iprepdata.txt")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/reputation.csv")}
	if got := runs(stage, feed, "none"); got.Outcome != Changed || parsedList(t, stage, &feed) != "192.0.2.10\n" {
		t.Fatalf("run = %+v with the list %q, want ET_Cnc's address alone", got, parsedList(t, stage, &feed))
	}
	stage.Fetcher.ETBlock = []string{"ET_P2P"}
	if got := runs(stage, feed, "parse"); got.Outcome != Reparsed || parsedList(t, stage, &feed) != "198.51.100.40\n" {
		t.Errorf("parse = %+v with the list %q, want ET_P2P's address alone", got, parsedList(t, stage, &feed))
	}
}

// GIVEN a feed whose .txt address fails and whose mirror has no file extension
// WHEN the mirror answers THEN its list is read as one of the feed's own address is, and a later parse of the saved copy finds it as it was (#6713).
func TestAMirrorsListIsReadAsTheFeedsOwn(t *testing.T) {
	const body = "1.2.3.4 host 5.6.7.8\n9.9.9.9,8.8.8.8\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/list.txt" {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	own := testStage(t)
	plain := testFeed("ipv4", "enabled", "auto", srv.URL+"/other.txt")
	if got := runs(own, plain, "none"); got.Outcome != Changed {
		t.Fatalf("the feed's own address: %+v, want changed", got)
	}
	want := parsedList(t, own, &plain)

	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/list.txt")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/list")}
	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("the mirror: %+v, want changed", got)
	}
	if list := parsedList(t, stage, &feed); list != want {
		t.Errorf("the mirror's list = %q, want %q", list, want)
	}
	if stage.SettingsChanged(&feed) {
		t.Error("SettingsChanged after the mirror answered, want false: no setting changed")
	}
	if runs(stage, feed, "parse"); parsedList(t, stage, &feed) != want {
		t.Errorf("the list parsed again = %q, want %q", parsedList(t, stage, &feed), want)
	}
}

// GIVEN Core without a log folder, whose log is the service's output
// WHEN url gives no list THEN its refusal shows only if every address failed, once and as a failure, and a list script's output shows as a
// script's (#6713).
func TestMirrorsLogToTheServiceOutput(t *testing.T) {
	mirrorDown := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" || mirrorDown {
			_, _ = w.Write([]byte("%PDF-1.4\nnot a list\n"))
			return
		}
		_, _ = w.Write([]byte("203.0.113.1\n"))
	}))
	defer srv.Close()

	var out strings.Builder
	service := output.NewService(&out)
	stage := testStage(t)
	stage.Log, stage.Errors = service.Stream("update", nil), service.Entries("update", true)
	stage.ScriptDirs = []string{t.TempDir()}
	if err := os.WriteFile(filepath.Join(stage.ScriptDirs[0], "ip_pre_say.sh"), []byte("#!/bin/sh\necho hello from the script\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.PreScript = "ip_pre_say.sh"
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}

	if got := runs(stage, feed, "none"); got.Outcome != Changed {
		t.Fatalf("run = %+v, want changed", got)
	}
	if log := out.String(); strings.Contains(log, "REJECT") || !strings.Contains(log, "using mirror "+feed.Mirrors[0]) || !strings.Contains(log, "script: hello from the script\n") {
		t.Errorf("output after the mirror answered:\n%s", log)
	}

	out.Reset()
	mirrorDown = true
	if got := runs(stage, feed, "download"); got.Outcome != Failed || got.Stage != "fetch" {
		t.Fatalf("run = %+v, want failed at fetch", got)
	}
	log := out.String()
	if strings.Count(log, "REJECT") != 1 || !strings.Contains(log, "<3>update: pfb_validate: REJECT") || strings.Count(log, "all addresses failed") != 1 {
		t.Errorf("output after every address failed, want one REJECT line of url and one line of all addresses:\n%s", log)
	}
}

// GIVEN a feed that has mirrors and a login, or a credential set, which no page and no import makes
// WHEN url fails THEN no mirror is asked: the login never reaches another server (#6713).
func TestAFeedWithALoginAsksNoMirror(t *testing.T) {
	var mirrorHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mirror" {
			mirrorHits.Add(1)
		}
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer srv.Close()

	for name, login := range map[string]func(*feedset.List){
		"user":     func(l *feedset.List) { l.Username = "me" },
		"password": func(l *feedset.List) { l.Password = "secret" },
		"set":      func(l *feedset.List) { l.Credential, l.Request = "set", &feedcred.Request{URL: l.Source} },
	} {
		feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
		login(&feed)
		stage := testStage(t)
		var log strings.Builder
		stage.Log = &log
		if got := runs(stage, feed, "none"); got.Outcome != Failed || mirrorHits.Load() != 0 {
			t.Errorf("%s: run = %+v with %d requests to the mirror, want failed and none", name, got, mirrorHits.Load())
		}
		if strings.Contains(log.String(), "all addresses failed") {
			t.Errorf("%s: log = %q, want url alone tried", name, log.String())
		}
	}
}

// GIVEN a feed without a copy WHEN every address fails THEN the feed is marked for the next quarter hour, unless the job wants no retry (#6713).
func TestAllAddressesFailMarksTheFeedForRetry(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	for _, noRetry := range []bool{false, true} {
		stage := testStage(t)
		feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
		feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
		if got := stage.Run(t.Context(), &feed, Job{Ask: Check, NoRetry: noRetry}); got.Outcome != Failed || got.Stage != "fetch" {
			t.Fatalf("run = %+v, want failed at fetch", got)
		}
		if stage.ToRetry(&feed) == noRetry {
			t.Errorf("ToRetry = %v with NoRetry = %v", noRetry, noRetry)
		}
	}
}

// GIVEN a saved copy with an ETag
// WHEN url fails in its download THEN the mirror that the copy came from is asked with that ETag, and one whose copy has no record of its
// source without it (#6713).
func TestAMirrorIsAskedWithTheETagOfItsOwnCopyOnly(t *testing.T) {
	var cond []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" {
			_, _ = w.Write([]byte("%PDF-1.4\nnot a list\n"))
			return
		}
		cond = append(cond, r.Header.Get("If-None-Match"))
		w.Header().Set("ETag", `"m"`)
		if r.Header.Get("If-None-Match") == `"m"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte("203.0.113.1\n"))
	}))
	defer srv.Close()

	stage := testStage(t)
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/mirror")}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "198.51.100.1\n")
	for i, want := range []string{Changed, Unchanged} {
		if got := runs(stage, feed, "none"); got.Outcome != want {
			t.Fatalf("run %d = %+v, want %s", i, got, want)
		}
	}
	if err := os.Remove(filepath.Join(stage.Dirs["ipv4"], feed.Stem+sourceRecord)); err != nil {
		t.Fatal(err)
	}
	if got := runs(stage, feed, "none"); got.Outcome != Unchanged {
		t.Fatalf("run without the record = %+v, want unchanged by its digest", got)
	}
	if !slices.Equal(cond, []string{"", `"m"`, ""}) {
		t.Errorf("If-None-Match of the mirror = %q, want none, its own, none", cond)
	}
}

// GIVEN url that fails and two mirrors WHEN the run is cancelled during the first mirror's request THEN the second is not asked, and the log
// blames no address (#6713).
func TestCancelDuringAMirrorsRequestStopsTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var second atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			cancel()
			<-r.Context().Done()
		case "/second":
			second.Add(1)
		default:
			http.Error(w, "gone", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	stage := testStage(t)
	var log strings.Builder
	stage.Log = &log
	feed := testFeed("ipv4", "enabled", "auto", srv.URL+"/primary")
	feed.Mirrors = []string{hostURL(srv.URL, "feed.example", "/first"), hostURL(srv.URL, "feed.example", "/second")}
	if got := stage.Run(ctx, &feed, Job{Ask: Check}); got.Reason != "cancelled" || second.Load() != 0 {
		t.Errorf("run = %+v with %d requests to the second mirror, want cancelled and none", got, second.Load())
	}
	if strings.Contains(log.String(), "addresses failed") || strings.Contains(log.String(), "using mirror") {
		t.Errorf("log = %q, want no word on the addresses", log.String())
	}
}

// GIVEN a saved copy that a new setting refuses WHEN it is parsed again without asking its source THEN no address is blamed (#6713).
func TestAParseOfTheSavedCopyTriesNoAddresses(t *testing.T) {
	stage := testStage(t)
	stage.ConverterScripts = true
	var log strings.Builder
	stage.Log = &log
	feed := testFeed("ipv4", "enabled", "auto", "http://127.0.0.1:1/primary")
	feed.Mirrors = []string{"http://feed.example:1/mirror"}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".orig"), "<!DOCTYPE html><html><body>down</body></html>\n")
	if got := runs(stage, feed, "parse"); got.Reason != "converter_script_needed" || strings.Contains(log.String(), "all addresses failed") {
		t.Errorf("run = %+v with the log %q, want the refusal of the copy alone", got, log.String())
	}
}
