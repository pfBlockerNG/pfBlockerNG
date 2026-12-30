package feedfetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.11")}, nil
	}
	var out strings.Builder
	code, res = f.RunExtras(ctx, ExtrasVerb{Name: "bl", Args: []string{"ex"}, GeoIPShare: t.TempDir(), DBDir: t.TempDir(), Log: &out,
		Settings: ExtrasSettings{PassTimeout: limit, BlacklistEnabled: true, Providers: []BlacklistProvider{
			{ID: "ex", Title: "Example", Feed: "http://lists.example:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + "/cat/ex.tar.gz", Selected: true}}}})
	srv.Close() // waits for the handler
	return code, res, out.String(), did.Load()
}

// The Database download timeout ends a pass that runs longer, with its downloads, and the log says so (issue #6431).
func TestAPassLongerThanItsLimitIsStoppedAndLogged(t *testing.T) {
	code, res, log, answered := slowBlacklistRun(t, t.Context(), 10*time.Second, 100*time.Millisecond)
	if code == 0 || res.OK || len(res.Rows) != 1 || res.Rows[0].OK || answered {
		t.Errorf("(exit, result, server answered) = (%d, %+v, %v), want a failed pass with one failed row and no answer", code, res, answered)
	}
	for _, want := range []string{"Failed to Download ex.tar.gz", "Database download pass [ bl ] " + passTimedOut + "100ms"} {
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

// The limit is the pass's, not the downloads': the country conversion of dc and dcc ends with it too.
func TestThePassLimitCoversTheConversion(t *testing.T) {
	f := &Fetcher{RetryDelay: 1}
	ended := false
	var out strings.Builder
	code, _ := f.RunExtras(t.Context(), ExtrasVerb{Name: "dcc", GeoIPShare: t.TempDir(), DBDir: t.TempDir(), Log: &out,
		Settings: ExtrasSettings{Top1MProvider: "tranco", PassTimeout: 500 * time.Millisecond},
		Convert: func(ctx context.Context) bool {
			select {
			case <-ctx.Done():
				ended = true
			case <-time.After(10 * time.Second):
			}
			return true
		}})
	if !ended || code == 0 || !strings.Contains(out.String(), "Database download pass [ dcc ] "+passTimedOut+"500ms") {
		t.Errorf("(conversion ended, exit) = (%v, %d), want the conversion stopped at the limit, a failed pass and a line in the log:\n%s", ended, code, out.String())
	}
}
