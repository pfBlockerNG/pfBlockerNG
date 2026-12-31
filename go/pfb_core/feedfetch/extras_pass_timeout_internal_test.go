package feedfetch

import (
	"archive/tar"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const passTimedOut = "TIMED OUT after "

// slowBlacklistRun runs the bl verb for one provider whose server answers after the wait, with the pass limit given; answered is whether the
// server did, before the request ended (a limit that ends the pass before the request goes out is no answer either).
func slowBlacklistRun(t *testing.T, ctx context.Context, wait, limit time.Duration) (code int, res ExtrasResult, log string, answered bool) {
	t.Helper()
	var did atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(wait):
			did.Store(true)
			w.Write([]byte("not an archive"))
		case <-r.Context().Done():
		}
	}))
	f := &Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.11")}, nil
	}
	var out strings.Builder
	code, res = f.RunExtras(ctx, ExtrasVerb{Name: "bl", Args: []string{"ex"}, GeoIPShare: t.TempDir(), DBDir: t.TempDir(), Errors: &out,
		Settings: ExtrasSettings{PassTimeout: limit, BlacklistEnabled: true, Providers: []BlacklistProvider{
			{ID: "ex", Title: "Example", Feed: "http://lists.example:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + "/cat/ex.tar.gz",
				Username: "u", Password: "download", Selected: true}}}}) // a password that the log hides in the reason of a stopped download
	srv.Close() // waits for the handler
	return code, res, out.String(), did.Load()
}

// The Database Download Timeout ends a pass that runs longer, with its downloads, and the log says so (issue #6431).
func TestAPassLongerThanItsLimitIsStoppedAndLogged(t *testing.T) {
	code, res, log, answered := slowBlacklistRun(t, t.Context(), 10*time.Second, 100*time.Millisecond)
	if code == 0 || res.OK || len(res.Rows) != 1 || res.Rows[0].OK || answered {
		t.Errorf("(exit, result, server answered) = (%d, %+v, %v), want a failed pass with one failed row and no answer", code, res, answered)
	}
	for _, want := range []string{"Failed to Download ex.tar.gz [ stage=aborted reason=the pass reached the Database [redacted] timeout", "Database download pass [ bl ] " + passTimedOut + "0.1s and was stopped"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log does not say %q:\n%s", want, log)
		}
	}
}

// A pass with no limit is not bounded, and one that its caller stops did not reach its own limit.
func TestAPassWithinItsLimitIsNotStopped(t *testing.T) {
	if _, _, log, answered := slowBlacklistRun(t, t.Context(), 300*time.Millisecond, 0); !answered || strings.Contains(log, passTimedOut) {
		t.Errorf("a pass with no limit: server answered %v, log:\n%s", answered, log)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if code, _, log, answered := slowBlacklistRun(t, ctx, 10*time.Second, time.Hour); code == 0 || answered || strings.Contains(log, passTimedOut) {
		t.Errorf("a pass that its caller stopped: exit %d, server answered %v, log:\n%s", code, answered, log)
	}
}

// The country conversion is local work: it runs without the limit, also when the downloads used it up.
func TestThePassLimitLeavesTheConversionAlone(t *testing.T) {
	converted := false
	var out strings.Builder
	code, _ := (&Fetcher{}).RunExtras(t.Context(), ExtrasVerb{Name: "dcc", GeoIPShare: t.TempDir(), DBDir: t.TempDir(), Errors: &out,
		Settings: ExtrasSettings{Top1MProvider: "tranco", PassTimeout: time.Nanosecond},
		Convert: func(ctx context.Context) bool {
			_, limited := ctx.Deadline()
			converted = !limited && ctx.Err() == nil
			return true
		}})
	if !converted || code != 0 || out.Len() != 0 {
		t.Errorf("(converted without a limit, exit) = (%v, %d), errors:\n%s", converted, code, out.String())
	}
}

// A pass whose limit stopped no download is not reported as stopped: here one provider has no archive, and the limit passes while the other's
// goes live.
func TestAPassThatEndedLateIsNotReportedAsStopped(t *testing.T) {
	const limit = time.Second
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	const domains = "adult.example\n"
	tw.WriteHeader(&tar.Header{Name: "bl/adult/domains", Mode: 0o644, Size: int64(len(domains))})
	tw.Write([]byte(domains))
	tw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone.tar" {
			http.NotFound(w, r)
			return
		}
		w.Write(archive.Bytes())
	}))
	t.Cleanup(srv.Close)
	real, late := rename, false
	rename = func(from, to string) error {
		if filepath.Base(to) == "ex" { // the category goes live
			late = true
			time.Sleep(limit)
		}
		return real(from, to)
	}
	t.Cleanup(func() { rename = real })
	f := &Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.11")}, nil
	}
	var out strings.Builder
	host := "http://lists.example:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	_, res := f.RunExtras(t.Context(), ExtrasVerb{Name: "bl", Args: []string{"gone,ex"}, GeoIPShare: t.TempDir(), DBDir: t.TempDir(), Errors: &out,
		Settings: ExtrasSettings{PassTimeout: limit, BlacklistEnabled: true, Providers: []BlacklistProvider{
			{ID: "gone", Title: "Gone", Feed: host + "/gone.tar", Selected: true}, {ID: "ex", Title: "Example", Feed: host + "/ex.tar", Selected: true}}}})
	if len(res.Rows) != 2 || res.Rows[0].OK || !res.Rows[1].OK || !late || strings.Contains(out.String(), passTimedOut) {
		t.Errorf("(result, late) = (%+v, %v), want one failed and one late download, and no stopped pass; errors:\n%s", res, late, out.String())
	}
}
