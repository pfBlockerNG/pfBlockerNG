package feedfetch_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// #2658 on the Extras: an archive no directory of the publication has room for is refused before extraction, and the
// published file stays (pfb_extract_space_shortfall). PHP asks the real file system, so the shared corpus cannot pin it.
func TestAnExtrasArchiveWithoutRoomIsRefusedAndKeepsThePublishedFile(t *testing.T) {
	const database = "new \xab\xcd\xefMaxMind.com"
	body := bytes.NewBuffer(gzipOf(t, tarNamed(t, "GeoLite2-Country_1/GeoLite2-Country.mmdb", []byte(database))))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body.Bytes()) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	share := t.TempDir()
	target := filepath.Join(share, "GeoLite2-Country.mmdb")
	if err := os.WriteFile(target, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		free uint64
		want string
	}{{"room for the archive", uint64(body.Len()), database}, {"one byte short", uint64(body.Len() - 1), "old\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(target, []byte("old\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f := &feedfetch.Fetcher{RetryDelay: 1}
			f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.5")}, nil
			}
			f.FreeBytes = func(string) (uint64, bool) { return tc.free, true }
			url := "http://download.maxmind.com:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) + "/db"
			res := f.DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: t.TempDir()},
				[]feedfetch.Extra{{Kind: "geoip", URL: url, Dir: share, Download: "GeoLite2-Country.tar.gz", File: "GeoLite2-Country.mmdb"}})
			got, _ := os.ReadFile(target)
			if string(got) != tc.want || res.OK != (tc.want == database) {
				t.Errorf("(ok, database) = (%v, %q), want %q", res.OK, got, tc.want)
			}
			if r := res.Rows[0]; !res.OK && (r.Stage != "size" || r.Reason != "staging_space_low") {
				t.Errorf("refusal (stage, reason) = (%q, %q), want (size, staging_space_low)", r.Stage, r.Reason)
			}
		})
	}
}

// #2658 on a blacklist row: a category archive no directory has room for is refused before extraction, and the
// category folder stays.
func TestACategoryArchiveWithoutRoomKeepsTheFolder(t *testing.T) {
	var tarball bytes.Buffer
	tw := tar.NewWriter(&tarball)
	if err := tw.WriteHeader(&tar.Header{Name: "bl/adult/domains", Mode: 0o644, Size: 4}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte("new\n"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	zw.Write(tarball.Bytes())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body.Bytes()) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	for _, tc := range []struct {
		name string
		free uint64
		want string
	}{{"room for the archive", uint64(body.Len()), "new\n"}, {"one byte short", uint64(body.Len() - 1), "old\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			db := t.TempDir()
			published := filepath.Join(db, "ut1", "ut1_adult")
			if err := os.Mkdir(filepath.Dir(published), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(published, []byte("old\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f := &feedfetch.Fetcher{RetryDelay: 1}
			f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.9")}, nil
			}
			f.FreeBytes = func(string) (uint64, bool) { return tc.free, true }
			url := "http://bl.example:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) + "/ut1.tar.gz"
			res := f.DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: db}, []feedfetch.Extra{
				{Kind: "blacklist", URL: url, Dir: db, Download: "ut1.tar.gz", File: "ut1.tar.gz", Name: "UT1"}})
			got, _ := os.ReadFile(published)
			if string(got) != tc.want || res.OK != (tc.want == "new\n") {
				t.Errorf("(ok, ut1/ut1_adult) = (%v, %q), want ut1/ut1_adult %q", res.OK, got, tc.want)
			}
			if r := res.Rows[0]; !res.OK && (r.Stage != "size" || r.Reason != "staging_space_low") {
				t.Errorf("refusal (stage, reason) = (%q, %q), want (size, staging_space_low)", r.Stage, r.Reason)
			}
		})
	}
}

// An Extra of a kind not translated yet fails before anything is fetched or written.
func TestAnExtraOfAnUntranslatedKindIsRefusedBeforeItIsFetched(t *testing.T) {
	var asked atomic.Bool
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked.Store(true) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	f := &feedfetch.Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.5")}, nil
	}
	dir := t.TempDir()
	url := "http://dsi.ut-capitole.fr:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) + "/blacklists/download/ads.tar.gz"
	res := f.DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir},
		[]feedfetch.Extra{{Kind: "unknown", URL: url, Dir: dir, Download: "ads.tar.gz", File: "ads"}})
	srv.Close()
	entries, _ := os.ReadDir(dir)
	if res.OK || asked.Load() || len(entries) != 0 {
		t.Errorf("(ok, fetched, files) = (%v, %v, %d), want (false, false, 0)", res.OK, asked.Load(), len(entries))
	}
	if r := res.Rows[0]; r.Stage != "unsupported" {
		t.Errorf("refusal stage = %q, want unsupported", r.Stage)
	}
}

// A run whose context has ended is aborted, not failed by MaxMind: no geoip row reports a MaxMind error that would read
// as a bad key or a bad download (#4059 review).
func TestAnEndedContextIsNoMaxMindError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &feedfetch.Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.7")}, nil
	}
	share := t.TempDir()
	res := f.DownloadExtras(ctx, feedfetch.ExtrasConfig{DBDir: t.TempDir(), MaxMindAccount: "1", MaxMindKey: "k"},
		[]feedfetch.Extra{{Kind: "geoip", URL: "http://download.maxmind.com:9/geoip/databases/GeoLite2-Country/download?suffix=tar.gz",
			Dir: share, Download: "GeoLite2-Country.tar.gz", File: "GeoLite2-Country.mmdb"}})
	if res.OK || res.MaxMindError {
		t.Errorf("(ok, maxmind error) = (%v, %v), want (false, false)", res.OK, res.MaxMindError)
	}
	// The refusal names the aborted run, never a fault of the feed or the key.
	if r := res.Rows[0]; r.Stage != "aborted" || r.Reason != context.Canceled.Error() {
		t.Errorf("refusal (stage, reason) = (%q, %q), want (aborted, %q)", r.Stage, r.Reason, context.Canceled)
	}
}

// A run cancelled while a geoip row downloads is aborted, not failed by MaxMind (#4059 review).
func TestARunCancelledMidTransferIsNoMaxMindError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	f := &feedfetch.Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.7")}, nil
	}
	url := "http://download.maxmind.com:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) +
		"/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"
	res := f.DownloadExtras(ctx, feedfetch.ExtrasConfig{DBDir: t.TempDir(), MaxMindAccount: "1", MaxMindKey: "k"},
		[]feedfetch.Extra{{Kind: "geoip", URL: url, Dir: t.TempDir(), Download: "GeoLite2-Country.tar.gz", File: "GeoLite2-Country.mmdb"}})
	if res.OK || res.MaxMindError {
		t.Errorf("(ok, maxmind error) = (%v, %v), want (false, false)", res.OK, res.MaxMindError)
	}
	// The refusal names the aborted run, never a fault of the feed or the key.
	if r := res.Rows[0]; r.Stage != "aborted" || r.Reason != context.Canceled.Error() {
		t.Errorf("refusal (stage, reason) = (%q, %q), want (aborted, %q)", r.Stage, r.Reason, context.Canceled)
	}
}

// #2658 on the TOP1M row: a list archive no directory has room for is refused before extraction, and the list stays.
func TestATop1MListWithoutRoomKeepsTheList(t *testing.T) {
	var body bytes.Buffer
	zw := zip.NewWriter(&body)
	w, err := zw.Create("top-1m.csv")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("1,new.example\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body.Bytes()) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	db := t.TempDir()
	list := filepath.Join(db, "top-1m.csv")
	if err := os.WriteFile(list, []byte("1,old.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &feedfetch.Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.11")}, nil
	}
	f.FreeBytes = func(string) (uint64, bool) { return uint64(body.Len() - 1), true }
	url := "http://tranco-list.eu:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) + "/top-1m.csv.zip"
	res := f.DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: db}, []feedfetch.Extra{
		{Kind: "top1m", URL: url, Dir: db, Download: "top-1m.csv.zip", File: "top-1m.csv", Provider: "tranco"}})
	got, _ := os.ReadFile(list)
	if r := res.Rows[0]; res.OK || string(got) != "1,old.example\n" || r.Stage != "size" || r.Reason != "staging_space_low" {
		t.Errorf("(ok, list, stage, reason) = (%v, %q, %q, %q), want (false, the old list, size, staging_space_low)",
			res.OK, got, r.Stage, r.Reason)
	}
}

// A self-hosted source's transfer error names the URL as the row has it, its query too: a key typed into a Blacklist URL
// is no known secret (#5492).
func TestATransferRefusalNamesTheURLAsConfigured(t *testing.T) {
	port := strconv.Itoa(freeport.Get(t)) // nothing listens: the transfer fails with the client's error
	f := &feedfetch.Fetcher{RetryDelay: 1}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	db := t.TempDir()
	res := f.DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: db}, []feedfetch.Extra{{Kind: "blacklist",
		URL: "http://lists.example:" + port + "/bl.tar.gz?key=qtoken", Dir: db, Download: "bl.tar.gz", File: "bl.tar.gz", Name: "BL"}})
	if r := res.Rows[0]; res.OK || !strings.Contains(r.Reason, "/bl.tar.gz?key=qtoken") {
		t.Errorf("(ok, reason, detected) = (%v, %q, %q), want a refusal naming the URL with its query", res.OK, r.Reason, r.Detected)
	}
}

// A TOP1M body declared past the transfer ceiling is a size refusal, whether the dcc probe or the download meets it.
func TestATOP1MBodyPastTheCeilingIsASizeRefusal(t *testing.T) {
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(feedfetch.DefaultMaxBytes+1, 10))
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, detect := range []bool{true, false} {
		dir := t.TempDir()
		res := extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir, Detect: detect},
			[]feedfetch.Extra{{Kind: "top1m", URL: "http://tranco-list.eu:" + u.Port() + "/top-1m.csv.zip", Dir: dir,
				Download: "top-1m.csv.zip", File: "top-1m.csv", Provider: "tranco"}})
		if r := res.Rows[0]; res.OK || r.Stage != "size" || r.Reason != "download_too_large" {
			t.Errorf("detect %v: refusal (stage, reason) = (%q, %q), want (size, download_too_large)", detect, r.Stage,
				r.Reason)
		}
	}
}
