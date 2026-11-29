package feedfetch_test

// Issue #4304: Go's pure resolver answers a host from /etc/hosts with an IPv4-mapped IPv6 address (::ffff:a.b.c.d),
// where DNS and a literal give plain IPv4. The feed-host guard must read the mapped form as the IPv4 address it is, both
// for the box's own addresses and for the exempted ranges, and must still refuse a mapped address it does not permit.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

func TestAHostAnsweredAsAnIPv4MappedAddressIsVettedAsIPv4(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("192.0.2.1\n"))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name  string
		allow []netip.Prefix
	}{
		{"the box's own address", nil},
		{"an exempted range", []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed := fetcherFor(t)
			f.Policy.Allow = tc.allow
			f.Policy.Resolve = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.AddrFrom16(netip.MustParseAddr("127.0.0.1").As16())}, nil
			}
			res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://easylist.example:" + port(t, srv.URL) + "/list", Timeout: time.Second})
			if !res.OK {
				t.Fatalf("a host answered as ::ffff:127.0.0.1 was not fetched: %+v", res)
			}
			if got := published(t, feed); got != "192.0.2.1\n" {
				t.Fatalf("published %q, want the served body", got)
			}
		})
	}
}

func TestAnIPv4MappedAddressTheGuardDoesNotPermitIsStillRefused(t *testing.T) {
	f, feed := fetcherFor(t)
	f.Policy.Allow = []netip.Prefix{netip.MustParsePrefix("192.168.89.0/24")}
	f.Policy.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.AddrFrom16(netip.MustParseAddr("192.168.1.50").As16())}, nil
	}
	res := f.Ingest(context.Background(), feed, feedfetch.Request{URL: "http://rebind.example/list", Timeout: time.Second})
	if res.OK || res.Reason != "feed host resolves to a non-permitted address" {
		t.Fatalf("a mapped address outside the permitted range was fetched: %+v", res)
	}
}
