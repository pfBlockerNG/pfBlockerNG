package feedfetch_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// ownBox is a firewall whose LAN address is 10.9.8.1 and whose WAN address is 198.51.100.1, a remote feed server at 127.0.0.2,
// which is on the exceptions list, and a server on the firewall itself at 127.0.0.1, which counts its requests.
func ownBox(t *testing.T, names map[string][]string, answer http.HandlerFunc) (f *feedfetch.Fetcher, remote, own string, asked *atomic.Int32) {
	t.Helper()
	asked = new(atomic.Int32)
	box := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		io.WriteString(w, "198.51.100.77\n")
	}))
	t.Cleanup(box.Close)
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no second loopback address: %v", err) // FreeBSD has 127.0.0.1 only
	}
	far := httptest.NewUnstartedServer(answer)
	far.Listener.Close()
	far.Listener = ln
	far.Start()
	t.Cleanup(far.Close)
	return &feedfetch.Fetcher{RetryDelay: time.Millisecond, Policy: feedfetch.Policy{
		Self:  []netip.Addr{netip.MustParseAddr("10.9.8.1"), netip.MustParseAddr("198.51.100.1")},
		Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")},
		Resolve: func(_ context.Context, host string) (addrs []netip.Addr, _ error) {
			for _, a := range names[host] {
				addrs = append(addrs, netip.MustParseAddr(a))
			}
			return addrs, nil
		}}}, far.URL, box.URL, asked
}

// Scenario: GIVEN a feed on a remote server WHEN it redirects to an address of the firewall itself, by number or by name
// THEN the download is refused, unless the address is on the exceptions list (issue #5270; release 4.0: #5000).
func TestARedirectToTheFirewallItselfIsRefusedUnlessExcepted(t *testing.T) {
	t.Parallel()
	names := map[string][]string{"loop.example": {"127.0.0.1"}, "loop6.example": {"::1"}, "mixed.example": {"203.0.113.5", "127.0.0.1"}}
	for _, tc := range []struct{ name, host, except string }{
		{"the IPv4 loopback", "127.0.0.1", "127.0.0.1/32"},
		{"a name for the IPv6 loopback", "loop6.example", ""},
		{"a name for the loopback", "loop.example", "127.0.0.1/32"},
		{"a name with a public address too", "mixed.example", ""},
		{"the LAN address", "10.9.8.1", ""},
		{"the WAN address", "198.51.100.1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var to string
			f, remote, own, asked := ownBox(t, names, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) })
			to = "http://" + tc.host + ":" + port(t, own) + "/A.txt"
			feed := feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"}
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: remote + "/a/A.txt", Timeout: 2 * time.Second})
			if res.Reason != nonPermitted || asked.Load() != 0 {
				t.Errorf("a redirect to %s: %+v after %d requests to the firewall, want %q and none", to, res, asked.Load(), nonPermitted)
			}
			if tc.except == "" {
				return
			}
			f.Allow = append(f.Allow, netip.MustParsePrefix(tc.except))
			if res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: remote + "/a/A.txt", Timeout: 2 * time.Second}); !res.OK || asked.Load() != 1 {
				t.Errorf("a redirect to the excepted %s: %+v after %d requests, want the feed", to, res, asked.Load())
			}
		})
	}
}

// Scenario: GIVEN a feed on a server with a name WHEN one of its addresses is the firewall's own
// THEN the check and the download refuse it (issue #5270; release 4.0: #5000).
func TestAFeedHostNamedForTheFirewallAndAnotherServerIsRefused(t *testing.T) {
	t.Parallel()
	for name, own := range map[string]string{"the loopback": "127.0.0.1", "the LAN address": "10.9.8.1", "the WAN address": "198.51.100.1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _, box, asked := ownBox(t, map[string][]string{"feed.example": {"203.0.113.5", own}}, http.NotFound)
			url := "http://feed.example:" + port(t, box) + "/a/A.txt"
			if reason := f.Check(context.Background(), url, false); reason != nonPermitted {
				t.Errorf("the check: %q, want %q", reason, nonPermitted)
			}
			res := f.Ingest(context.Background(), feedfetch.Feed{Dir: t.TempDir(), Name: "FEED"}, feedfetch.Request{URL: url, Timeout: 2 * time.Second})
			if res.Reason != nonPermitted || asked.Load() != 0 {
				t.Errorf("the download: %+v after %d requests to the firewall, want %q and none", res, asked.Load(), nonPermitted)
			}
		})
	}
}

// Scenario: GIVEN a feed on a server with a name WHEN its answer is the firewall itself only after the check
// THEN the download is refused: only a feed that names the firewall from the start is read from it (issue #5270).
func TestAFeedWhoseHostTurnsIntoTheFirewallIsRefused(t *testing.T) {
	t.Parallel()
	web, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "198.51.100.77\n") })
	for name, req := range map[string]feedfetch.Request{
		"http":  {URL: "http://feed.example:" + port(t, web) + "/a/A.txt"},
		"ftp":   {URL: "ftp://feed.example/A.txt"},
		"rsync": {URL: "rsync://feed.example/m/A.txt", Rsync: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bin, recorded := recordingRsync(t)
			f, feed := quickFetcher(t)
			f.RsyncBin, f.Allow = bin, nil
			var calls atomic.Int32
			f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				if calls.Add(1) <= 2 { // the check looks the name up twice
					return addrs("203.0.113.5"), nil
				}
				return addrs("127.0.0.1"), nil
			}
			req.Timeout = 2 * time.Second
			if res := f.Ingest(context.Background(), feed, req); res.Reason != nonPermitted || recorded("args") != "<none>" {
				t.Errorf("the download: %+v, rsync %q, want %q and no rsync", res, recorded("args"), nonPermitted)
			}
		})
	}
}

// Scenario: GIVEN an rsync feed whose host is the firewall itself WHEN it is downloaded THEN rsync reads it, with no entry on the exceptions list.
func TestAnRsyncFeedOnTheFirewallItselfNeedsNoException(t *testing.T) {
	t.Parallel()
	bin, recorded := recordingRsync(t)
	f, feed := quickFetcher(t)
	f.RsyncBin, f.Allow, f.Resolve = bin, nil, func(context.Context, string) ([]netip.Addr, error) { return addrs("127.0.0.1"), nil }
	if res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "rsync://box.example/A.txt", Rsync: true}); !res.OK {
		t.Errorf("the download: %+v, rsync %q", res, recorded("args"))
	}
}

// Scenario: GIVEN an rsync feed whose host is the firewall itself WHEN its answer is another private server after the check
// THEN the download is refused: only the firewall's own addresses need no entry on the exceptions list.
func TestAFeedOnTheFirewallItselfThatTurnsIntoAnotherServerIsRefused(t *testing.T) {
	t.Parallel()
	bin, recorded := recordingRsync(t)
	f, feed := quickFetcher(t)
	f.RsyncBin, f.Allow = bin, nil
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) { return addrs("127.0.0.1"), nil }
	rebindAfter(f, 1) // the check looks up a name of the firewall once
	if res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "rsync://box.example/A.txt", Rsync: true}); res.Reason != nonPermitted || recorded("args") != "<none>" {
		t.Errorf("the download: %+v, rsync %q, want %q and no rsync", res, recorded("args"), nonPermitted)
	}
}

// Scenario: GIVEN an FTP feed whose host is the firewall itself, and an HTTP proxy WHEN it is downloaded
// THEN the proxy is asked for it, with no entry on the exceptions list.
func TestAnFTPFeedOnTheFirewallItselfNeedsNoExceptionBehindAProxy(t *testing.T) {
	t.Parallel()
	proxy, asked := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "198.51.100.77\n") })
	f, feed := quickFetcher(t)
	f.Proxy, _ = url.Parse(proxy)
	f.Allow, f.Resolve = nil, func(context.Context, string) ([]netip.Addr, error) { return addrs("127.0.0.1"), nil }
	if res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "ftp://box.example/A.txt"}); !res.OK || asked.Load() != 1 {
		t.Errorf("the download: %+v after %d requests to the proxy, want the feed", res, asked.Load())
	}
}
