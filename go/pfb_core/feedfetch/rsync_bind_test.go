//go:build unix

package feedfetch_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #5329: an RSync feed leaves from the address of its group's cURL Interface, as the other feeds do.

func TestAnRsyncTransferLeavesFromTheBindAddress(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.2:0")
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skip("127.0.0.2 is not a loopback address on this host")
	} else if err != nil {
		t.Fatal(err)
	}
	probe.Close()

	bin, from := rsyncDaemon(t, "")
	for _, url := range []string{"rsync://feed.example/open/list.txt", "feed.example::open/list.txt"} {
		for _, c := range []struct {
			bind netip.Addr
			want string // the client address the daemon sees; "" when none may reach it
		}{
			{netip.Addr{}, "127.0.0.1"},
			{netip.MustParseAddr("127.0.0.2"), "127.0.0.2"},
			{netip.MustParseAddr("::ffff:127.0.0.2"), "127.0.0.2"},
			{netip.MustParseAddr("::1"), ""}, // no address of the pinned one's family: never the default route
		} {
			f, feed := quickFetcher(t)
			f.RsyncBin = bin
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: url, Rsync: true, BindAddr: c.bind, Timeout: 30 * time.Second})
			got := ""
			select { // the daemon records a client before it serves it, so before a transfer ends
			case got = <-from:
			default:
			}
			if res.OK != (c.want != "") || got != c.want {
				t.Errorf("%s from %v: %+v, the daemon saw %q, want %q", url, c.bind, res, got, c.want)
			}
		}
	}
}

func TestTheRsyncArgumentsOfABindAddressAndAnIPv6Pin(t *testing.T) {
	for _, c := range []struct {
		url, pin, bind string
		want           []string
	}{
		{"rsync://feed.example/m/l", "203.0.113.5", "", []string{"--timeout=5", "rsync://203.0.113.5/m/l"}},
		{"feed.example::m/l", "203.0.113.5", "192.0.2.7", []string{"--timeout=5", "--address=192.0.2.7", "203.0.113.5::m/l"}},
		{"feed.example::m/l", "203.0.113.5", "::ffff:192.0.2.7", []string{"--timeout=5", "--address=192.0.2.7", "203.0.113.5::m/l"}},
		{"rsync://feed.example:8873/m/l", "2001:db8::1", "2001:db8::7", []string{"--timeout=5", "--address=2001:db8::7", "rsync://[2001:db8::1]:8873/m/l"}},
		{"feed.example::m/l", "2001:db8::1", "", []string{"--timeout=5", "[2001:db8::1]::m/l"}},
	} {
		bin, recorded := recordingRsync(t)
		f, feed := quickFetcher(t)
		f.RsyncBin = bin
		f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(c.pin)}, nil
		}
		req := feedfetch.Request{URL: c.url, Rsync: true, Timeout: 30 * time.Second}
		if c.bind != "" {
			req.BindAddr = netip.MustParseAddr(c.bind)
		}
		if res := f.Ingest(context.Background(), feed, req); !res.OK {
			t.Errorf("%s: %+v", c.url, res)
		}
		want := append(slices.Clone(c.want), filepath.Join(feed.Dir, "FEED.raw"))
		if got := strings.Split(strings.TrimSpace(recorded("args")), "\n"); !slices.Equal(got, want) {
			t.Errorf("%s from %q: arguments %q, want %q", c.url, c.bind, got, want)
		}
	}
}

// The unspecified address binds nothing: the feed would leave by the default route, past the group's interface.
func TestAnUnspecifiedBindAddressIsRefusedBeforeAnyTransfer(t *testing.T) {
	web, hits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "web\n") })
	stub := newFTPStub(t, nil)
	for name, req := range map[string]feedfetch.Request{
		"http":  {URL: "http://feed.example:" + port(t, web) + "/list", Timeout: 30 * time.Second},
		"ftp":   ftpFeed(stub, "/list.txt"),
		"rsync": {URL: "rsync://feed.example/m/l", Rsync: true, Timeout: 30 * time.Second},
	} {
		for _, bind := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0"} {
			bin, recorded := recordingRsync(t)
			f, feed := quickFetcher(t)
			f.RsyncBin = bin
			if err := os.WriteFile(filepath.Join(feed.Dir, "FEED.orig"), []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			req.BindAddr = netip.MustParseAddr(bind)
			probe, ingest := f.Probe(context.Background(), feed, req), f.Ingest(context.Background(), feed, req)
			for step, res := range map[string]feedfetch.Result{"probe": probe, "ingest": ingest} {
				if res.OK || res.Reason != "bind_address_unspecified" {
					t.Errorf("%s %s from %s: %+v, want bind_address_unspecified", name, step, bind, res)
				}
			}
			if published(t, feed) != "old\n" || recorded("args") != "<none>" {
				t.Errorf("%s from %s: published %q, rsync arguments %q, want the old copy and no rsync", name, bind, published(t, feed), recorded("args"))
			}
		}
	}
	if hits.Load() != 0 || stub.hits.Load() != 0 {
		t.Errorf("%d HTTP and %d FTP connections, want none", hits.Load(), stub.hits.Load())
	}
}

// A feed of the box itself binds no address, so an unspecified one does not stop it.
func TestASelfHostedFeedIgnoresAnUnspecifiedBindAddress(t *testing.T) {
	web, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "web\n") })
	f, feed := quickFetcher(t)
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://localhost:" + port(t, web) + "/list",
		BindAddr: netip.IPv4Unspecified(), Timeout: 30 * time.Second})
	if !res.OK || published(t, feed) != "web\n" {
		t.Fatalf("%+v, published %q, want the feed", res, published(t, feed))
	}
}
