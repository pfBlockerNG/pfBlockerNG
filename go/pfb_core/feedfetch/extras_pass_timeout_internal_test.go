package feedfetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// slowBlacklistRun runs the bl verb for one provider whose server answers after the wait (or when the request ends), with the pass limit given.
func slowBlacklistRun(t *testing.T, wait, limit time.Duration) (code int, res ExtrasResult, log string, answered bool) {
	t.Helper()
	done := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(wait):
			w.Write([]byte("not an archive"))
			done <- true
		case <-r.Context().Done():
			done <- false
		}
	}))
	t.Cleanup(srv.Close)
	f := &Fetcher{RetryDelay: 1}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.11")}, nil
	}
	var out strings.Builder
	code, res = f.RunExtras(context.Background(), ExtrasVerb{Name: "bl", Args: []string{"ex"}, GeoIPShare: t.TempDir(), DBDir: t.TempDir(), Log: &out,
		Settings: ExtrasSettings{PassTimeout: limit, BlacklistEnabled: true, Providers: []BlacklistProvider{
			{ID: "ex", Title: "Example", Feed: "http://lists.example:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + "/cat/ex.tar.gz", Selected: true}}}})
	select {
	case answered = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the server saw no request")
	}
	return code, res, out.String(), answered
}

// The Database download timeout ends a pass that runs longer, with its downloads, and the log says which download failed (issue #6431).
func TestAPassLongerThanItsLimitIsStoppedAndLogged(t *testing.T) {
	start := time.Now()
	code, res, log, answered := slowBlacklistRun(t, 3*time.Second, 100*time.Millisecond)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the pass took %s, want it stopped at its 100 ms limit", took)
	}
	if code == 0 || res.OK || len(res.Rows) != 1 || res.Rows[0].OK || answered {
		t.Errorf("(exit, result, server answered) = (%d, %+v, %v), want a failed pass with one failed row and no answer", code, res, answered)
	}
	if !strings.Contains(log, "Failed to Download ex.tar.gz") {
		t.Errorf("the log does not name the stopped download:\n%s", log)
	}
}

// A pass with no limit (a settings file without the field) is not bounded: a download slower than another pass's limit is answered in full.
func TestAPassWithNoLimitIsNotStopped(t *testing.T) {
	if _, _, _, answered := slowBlacklistRun(t, 300*time.Millisecond, 0); !answered {
		t.Error("a pass with no limit was stopped before its server answered")
	}
	if _, _, _, answered := slowBlacklistRun(t, 300*time.Millisecond, 50*time.Millisecond); answered {
		t.Error("a pass with a 50 ms limit waited 300 ms for its server")
	}
}

// The limit is the pass's, not the downloads': the country conversion of dc and dcc ends with it too.
func TestThePassLimitCoversTheConversion(t *testing.T) {
	f := &Fetcher{RetryDelay: 1}
	ended := false
	code, _ := f.RunExtras(context.Background(), ExtrasVerb{Name: "dcc", GeoIPShare: t.TempDir(), DBDir: t.TempDir(),
		Settings: ExtrasSettings{Top1MProvider: "tranco", PassTimeout: 50 * time.Millisecond},
		Convert: func(ctx context.Context) bool {
			select {
			case <-ctx.Done():
				ended = true
			case <-time.After(10 * time.Second):
			}
			return true
		}})
	if !ended || code == 0 {
		t.Errorf("(conversion ended, exit) = (%v, %d), want the conversion stopped at the limit and a failed pass", ended, code)
	}
}
