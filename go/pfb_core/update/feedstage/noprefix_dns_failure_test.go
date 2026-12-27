package feedstage

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review L6 (issue #4473): an AS with no prefix of the family beside a domain whose lookup fails keeps the
// list a previous run published, and the update log's retention line says so.

// Scenario: a whois feed whose domain stops resolving while its AS stops holding prefixes of the family.
// Given an IPv4 whois feed of AS64500 and host.example whose list holds the AS's IPv4 range and the host's address, when
// asn.mmdb later lists only an IPv6 row for the AS and the host's lookup fails, then the batch fails (whois_failed), the
// lookup ran for the host, the list's bytes are unchanged, and the update log names the AS with no IPv4 prefix and says the
// last list stays.
func TestAnASWithNoPrefixBesideAFailedLookupKeepsThePublishedList(t *testing.T) {
	stage := testStage(t)
	var log bytes.Buffer
	stage.Log = &log
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	lookups, fail := 0, false
	stage.Fetcher.Lookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		lookups++
		if fail || network != "ip4" || host != "host.example" {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	feed := testFeed("ipv4", "enabled", "whois", "AS64500,host.example")
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the run while both entries resolve = %+v, want changed", got)
	}
	before := readFile(t, list)
	if !strings.Contains(before, "198.51.100.0/24") || !strings.Contains(before, "203.0.113.7") {
		t.Fatalf("the list = %q, want the AS's range and the host's address", before)
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	fail, lookups = true, 0
	log.Reset()
	got := run(stage, feed, "none")
	if got.Disposition != "failed" || got.Reason != "whois_failed" {
		t.Fatalf("the run = %+v, want whois_failed", got)
	}
	if lookups == 0 {
		t.Error("no lookup ran for host.example, want the failing DNS lookup exercised")
	}
	if after := readFile(t, list); after != before {
		t.Errorf("the list = %q, want the published bytes unchanged (%q)", after, before)
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; the last list stays, as every other entry failed\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
}
