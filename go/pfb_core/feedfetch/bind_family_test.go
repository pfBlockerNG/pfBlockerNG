//go:build unix

package feedfetch_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #5902: a group's cURL Interface has an IPv4 and an IPv6 address, and a download leaves from the one of the family of the
// address it connects to.

const noFamily = "bind_address_family_missing"

// Hosts of the tests: the loopback address is the one that answers, and the public one keeps the host from being the box itself.
var (
	v4Host   = addrs("127.0.0.1", "203.0.113.5")
	v6Host   = addrs("::1", "2001:db8::5")
	dualHost = addrs("127.0.0.1", "::1", "203.0.113.5", "2001:db8::5")
	dual6    = addrs("::1", "127.0.0.1", "2001:db8::5", "203.0.113.5")
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func answer(a []netip.Addr) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) { return slices.Clone(a), nil }
}

func addrOrNone(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}

// needLoopbacks skips on a host without the addresses the tests bind: ::1, and 127.0.0.2, which only the binding gives.
func needLoopbacks(t *testing.T) {
	t.Helper()
	for _, a := range []string{"127.0.0.2:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			t.Skipf("%s is not a loopback address on this host: %v", a, err)
		}
		ln.Close()
	}
}

// webServer answers "web\n" on both loopback families and records where each request came from.
func webServer(t *testing.T) (port string, sources func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var from []string
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		mu.Lock()
		from = append(from, host)
		mu.Unlock()
		io.WriteString(w, "web\n")
	})}}
	srv.Start()
	t.Cleanup(srv.Close)
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(from)
	}
}

func TestADownloadLeavesFromTheBindAddressOfTheFamilyItConnectsTo(t *testing.T) {
	needLoopbacks(t)
	for _, c := range []struct {
		name         string
		host         []netip.Addr
		bind, bindV6 string
		want         string // where the server sees the feed come from; "" when no connection may be made
	}{
		{"both families, a host with both", dualHost, "127.0.0.2", "::1", "127.0.0.2"},
		{"both families, a host with both, IPv6 first", dual6, "127.0.0.2", "::1", "::1"},
		{"both families, an IPv6 host", v6Host, "127.0.0.2", "::1", "::1"},
		{"both families, an IPv4 host", v4Host, "127.0.0.2", "::1", "127.0.0.2"},
		{"IPv6 only, a host with both", dualHost, "", "::1", "::1"},
		{"IPv4 only, a host with both, IPv6 first", dual6, "127.0.0.2", "", "127.0.0.2"},
		{"IPv6 only, an IPv4 host", v4Host, "", "::1", ""},
		{"IPv4 only, an IPv6 host", v6Host, "127.0.0.2", "", ""},
		// A platform that sends one address of either family in bindAddress.
		{"bindAddress alone, IPv6, a host with both", dualHost, "::1", "", "::1"},
		{"bindAddress alone, IPv6, an IPv4 host", v4Host, "::1", "", ""},
	} {
		for _, noFilter := range []bool{false, true} {
			t.Run(c.name+"/filter off "+strconv.FormatBool(noFilter), func(t *testing.T) {
				run := func(req feedfetch.Request) (feedfetch.Result, string, func(string) string) {
					bin, recorded := recordingRsync(t)
					f, feed := quickFetcher(t)
					f.RsyncBin, f.NoFilter, f.Resolve = bin, noFilter, answer(c.host)
					if err := os.WriteFile(filepath.Join(feed.Dir, "FEED.orig"), []byte("old\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					req.Timeout, req.BindAddr, req.BindAddrV6 = 30*time.Second, addrOrNone(c.bind), addrOrNone(c.bindV6)
					return f.Ingest(context.Background(), feed, req), published(t, feed), recorded
				}
				check := func(kind string, res feedfetch.Result, list, body string, from, want []string) {
					t.Helper()
					if c.want == "" {
						want, body = nil, "old\n"
					}
					if res.OK != (c.want != "") || !res.OK && res.Reason != noFamily || list != body || !slices.Equal(from, want) {
						t.Errorf("%s: %+v, published %q, from %q; want %q from %q", kind, res, list, from, body, want)
					}
				}

				port, sources := webServer(t)
				res, list, _ := run(feedfetch.Request{URL: "http://feed.example:" + port + "/list"})
				check("http", res, list, "web\n", sources(), []string{c.want})

				stub := newFTPStubOn(t, ":0", nil)
				res, list, _ = run(ftpFeed(stub, "/list.txt"))
				check("ftp", res, list, "stub\n", stub.sources(), []string{c.want, c.want}) // control and data

				res, list, recorded := run(feedfetch.Request{URL: "rsync://feed.example/m/l", Rsync: true})
				var bound []string
				for _, arg := range strings.Split(recorded("args"), "\n") {
					if a, ok := strings.CutPrefix(arg, "--address="); ok {
						bound = append(bound, a)
					}
				}
				check("rsync", res, list, "r\n", bound, []string{c.want})
				to := "rsync://" + map[bool]string{true: "[::1]", false: "127.0.0.1"}[c.want == "::1"] + "/m/l"
				if noFilter {
					to = "rsync://feed.example/m/l" // the name, for rsync to try the host's other addresses of the family
				}
				if c.want != "" && !strings.Contains(recorded("args"), to+"\n") {
					t.Errorf("rsync arguments %q, want the source %s", recorded("args"), to)
				}
				if c.want == "" && recorded("args") != "<none>" {
					t.Errorf("rsync ran with %q, want no run", recorded("args"))
				}
			})
		}
	}
}

// The filter still judges every address of the host, one of a family that the interface lacks included, and the address of
// the connection is one that this transfer's own lookup judged.
func TestTheFeedHostFilterJudgesTheAddressThatIsConnectedTo(t *testing.T) {
	needLoopbacks(t)
	port, sources := webServer(t)
	stub := newFTPStubOn(t, ":0", nil)
	for name, req := range map[string]feedfetch.Request{
		"http":  {URL: "http://feed.example:" + port + "/list"},
		"ftp":   ftpFeed(stub, "/list.txt"),
		"rsync": {URL: "rsync://feed.example/m/l", Rsync: true},
	} {
		req.Timeout, req.BindAddrV6 = 30*time.Second, netip.MustParseAddr("::1")
		ingest := func(resolve func(context.Context, string) ([]netip.Addr, error)) (feedfetch.Result, string) {
			bin, recorded := recordingRsync(t)
			f, feed := quickFetcher(t)
			f.RsyncBin, f.Resolve = bin, resolve
			return f.Ingest(context.Background(), feed, req), recorded("args")
		}
		for _, host := range [][]netip.Addr{
			addrs("203.0.113.5", "fd00::1"),            // the one that would be connected to
			addrs("fe80::1", "2001:db8::5"),            // before it
			addrs("::1", "2001:db8::5", "192.168.0.1"), // of the other family
			addrs("::ffff:10.0.0.1", "::1", "2001:db8::5"),
		} {
			if res, args := ingest(answer(host)); res.OK || res.Reason != nonPermitted || args != "<none>" {
				t.Errorf("%s from %v: %+v, rsync %q; want %q", name, host, res, args, nonPermitted)
			}
		}

		lookups := 0
		ingest(func(context.Context, string) ([]netip.Addr, error) { lookups++; return addrs("10.0.0.1"), nil })
		entry := lookups // what a host refused at the entry gate takes; the transfer looks it up again
		lookups = 0
		res, args := ingest(func(context.Context, string) ([]netip.Addr, error) {
			if lookups++; lookups > entry {
				return addrs("203.0.113.5", "fd00::1"), nil
			}
			return dualHost, nil
		})
		if res.OK || res.Reason != nonPermitted || args != "<none>" || lookups <= entry {
			t.Errorf("%s, private since the entry gate: %+v, rsync %q, %d lookups; want %q", name, res, args, lookups, nonPermitted)
		}
	}
	if got := append(sources(), stub.sources()...); len(got) != 0 {
		t.Errorf("connections from %q, want none", got)
	}
}

// A redirect's host is reached as the feed's own: by a family that the interface has, or not at all.
func TestARedirectIsFollowedFromTheBindAddressOfItsHostsFamily(t *testing.T) {
	needLoopbacks(t)
	port, sources := webServer(t)
	first, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://second.example:"+port+"/list", http.StatusFound)
	})
	u, _ := url.Parse(first)
	for _, noFilter := range []bool{false, true} {
		for _, bindV6 := range []string{"::1", ""} {
			f, feed := quickFetcher(t)
			f.NoFilter = noFilter
			f.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
				if host == "second.example" {
					return v6Host, nil
				}
				return v4Host, nil
			}
			before := len(sources())
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://feed.example:" + u.Port() + "/list", Timeout: 30 * time.Second,
				BindAddr: netip.MustParseAddr("127.0.0.2"), BindAddrV6: addrOrNone(bindV6)})
			from := sources()[before:]
			if bindV6 == "" && (res.OK || res.Reason != noFamily || len(from) != 0) {
				t.Errorf("filter off %t, IPv4 only: %+v from %q, want %s and no connection", noFilter, res, from, noFamily)
			}
			if bindV6 != "" && (!res.OK || !slices.Equal(from, []string{"::1"})) {
				t.Errorf("filter off %t, both families: %+v from %q, want the list from ::1", noFilter, res, from)
			}
		}
	}
}

// Through a proxy the connection goes to the proxy, so its family counts and the feed host's does not.
func TestThroughAProxyTheProxysFamilyCounts(t *testing.T) {
	needLoopbacks(t)
	port, sources := webServer(t)
	for _, source := range []string{"http://feed.example/list", "ftp://feed.example/list.txt"} {
		for _, c := range []struct{ bind, bindV6, want string }{{"127.0.0.2", "", "127.0.0.2"}, {"127.0.0.2", "::1", "127.0.0.2"}, {"", "::1", ""}} {
			f, feed := quickFetcher(t)
			f.Resolve = answer(v6Host)
			f.Proxy, _ = url.Parse("http://127.0.0.1:" + port)
			before := len(sources())
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: source, Timeout: 30 * time.Second,
				BindAddr: addrOrNone(c.bind), BindAddrV6: addrOrNone(c.bindV6)})
			from := sources()[before:]
			if c.want != "" && (!res.OK || !slices.Equal(from, []string{c.want})) || c.want == "" && (res.OK || res.Reason != noFamily || len(from) != 0) {
				t.Errorf("%s from %q and %q: %+v, the proxy saw %q, want %q", source, c.bind, c.bindV6, res, from, c.want)
			}
		}
	}
}

func TestAnUnspecifiedIPv6BindAddressIsRefused(t *testing.T) {
	port, sources := webServer(t)
	for _, unspecified := range []string{"::", "::ffff:0.0.0.0"} {
		f, feed := quickFetcher(t)
		res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://feed.example:" + port + "/list", Timeout: 30 * time.Second,
			BindAddr: netip.MustParseAddr("127.0.0.1"), BindAddrV6: netip.MustParseAddr(unspecified)})
		if res.OK || res.Reason != "bind_address_unspecified" || len(sources()) != 0 {
			t.Errorf("%s: %+v from %q, want bind_address_unspecified and no connection", unspecified, res, sources())
		}
	}
}

// With the feed-host filter off, an address that does not answer is followed by the next one, of the other family too.
func TestWithTheFilterOffTheNextAddressIsTriedFromItsOwnFamily(t *testing.T) {
	needLoopbacks(t)
	url, hits := countingServer(t, func(w http.ResponseWriter, r *http.Request) { // on 127.0.0.1 alone
		if host, _, _ := net.SplitHostPort(r.RemoteAddr); host != "127.0.0.2" {
			t.Errorf("the request came from %s, want 127.0.0.2", host)
		}
		io.WriteString(w, "web\n")
	})
	f, feed := quickFetcher(t)
	f.NoFilter, f.Resolve = true, answer(dual6)
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://feed.example:" + port(t, url) + "/list", Timeout: 30 * time.Second,
		BindAddr: netip.MustParseAddr("127.0.0.2"), BindAddrV6: netip.MustParseAddr("::1")})
	if !res.OK || published(t, feed) != "web\n" || hits.Load() != 1 {
		t.Fatalf("%+v, published %q after %d requests, want the list over IPv4", res, published(t, feed), hits.Load())
	}
}

// boundRequests is a request of each kind for feed.example, to the ports of a web server and an FTP stub, with a source address of each family.
func boundRequests(web, ftp string) map[string]feedfetch.Request {
	reqs := map[string]feedfetch.Request{
		"http":  {URL: "http://feed.example:" + web + "/list"},
		"ftp":   {URL: "ftp://feed.example:" + ftp + "/list.txt"},
		"rsync": {URL: "rsync://feed.example/m/l", Rsync: true},
	}
	for kind, req := range reqs {
		req.Timeout, req.BindAddr, req.BindAddrV6 = 30*time.Second, netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("::1")
		reqs[kind] = req
	}
	return reqs
}

// The connection goes to an address of the lookup that the filter judged, whatever a later lookup answers.
func TestABoundDownloadConnectsToTheJudgedAddressWhenALaterLookupDiffers(t *testing.T) {
	needLoopbacks(t)
	web, webSources := webServer(t)
	stub := newFTPStubOn(t, ":0", nil)
	for kind, req := range boundRequests(web, strconv.Itoa(stub.ln.Addr().(*net.TCPAddr).Port)) {
		lookups := 0
		ingest := func(resolve func() []netip.Addr) (feedfetch.Result, string) {
			bin, recorded := recordingRsync(t)
			f, feed := quickFetcher(t)
			f.RsyncBin = bin
			f.Resolve = func(context.Context, string) ([]netip.Addr, error) { lookups++; return resolve(), nil }
			return f.Ingest(context.Background(), feed, req), recorded("args")
		}
		ingest(func() []netip.Addr { return addrs("10.0.0.1") })
		judged := lookups + 1 // the entry gate's lookups, and the one the transfer judges
		lookups = 0
		res, args := ingest(func() []netip.Addr {
			if lookups > judged {
				return slices.Clone(v6Host) // answers too, and nothing judged it
			}
			return slices.Clone(v4Host)
		})
		if !res.OK || kind == "rsync" && !strings.Contains(args, "--address=127.0.0.2\nrsync://127.0.0.1/m/l\n") {
			t.Errorf("%s: %+v, rsync %q, want the list from 127.0.0.1", kind, res, args)
		}
	}
	if got := append(webSources(), stub.sources()...); !slices.Equal(got, []string{"127.0.0.2", "127.0.0.2", "127.0.0.2"}) {
		t.Errorf("connections from %q, want one for HTTP and two for FTP, all from 127.0.0.2", got)
	}
}

// A host that stops resolving after the entry gate is no missing family: the interface has nothing to do with it.
func TestALookupThatFailsAfterTheEntryGateIsNoMissingFamily(t *testing.T) {
	for kind, req := range boundRequests("9", "9") {
		bin, recorded := recordingRsync(t)
		f, feed := quickFetcher(t)
		f.RsyncBin, f.NoFilter = bin, true
		lookups := 0
		f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
			if lookups++; lookups > 1 {
				return nil, errors.New("no such host")
			}
			return slices.Clone(dualHost), nil
		}
		res := f.Ingest(context.Background(), feed, req)
		want := map[string]string{"http": "curl_incomplete", "ftp": "curl_incomplete", "rsync": "feed host did not resolve"}[kind]
		if res.OK || res.Reason != want || lookups < 2 || recorded("args") != "<none>" {
			t.Errorf("%s: %+v after %d lookups, rsync %q; want %q", kind, res, lookups, recorded("args"), want)
		}
	}
}

// With the feed-host filter on, an address that does not answer fails the feed; a proxy's addresses are tried in turn all the same.
func TestWithTheFilterOnOnlyTheFirstUsableAddressIsTried(t *testing.T) {
	needLoopbacks(t)
	web, hits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "web\n") }) // on 127.0.0.1 alone
	stub := newFTPStubOn(t, "127.0.0.1:0", nil)
	reqs := boundRequests(port(t, web), strconv.Itoa(stub.ln.Addr().(*net.TCPAddr).Port))
	for _, kind := range []string{"http", "ftp"} {
		for _, proxied := range []bool{false, true} {
			f, feed := quickFetcher(t)
			f.Resolve = answer(addrs("127.0.0.3", "127.0.0.1", "203.0.113.5"))
			f.Allow = append(f.Allow, netip.MustParsePrefix("127.0.0.3/32"))
			if proxied {
				f.Proxy, _ = url.Parse("http://proxy.example:" + port(t, web))
			}
			before := int(hits.Load()) + len(stub.sources())
			res := f.Ingest(context.Background(), feed, reqs[kind])
			if reached := int(hits.Load())+len(stub.sources()) > before; res.OK != proxied || reached != proxied || !proxied && res.Reason != "curl_incomplete" {
				t.Errorf("%s, proxied %t: %+v, second address reached %t; want both %t", kind, proxied, res, reached, proxied)
			}
		}
	}
}
