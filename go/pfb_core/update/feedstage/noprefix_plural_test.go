package feedstage

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review N2 (issue #4473): the no_prefixes line of two ASes with no prefix of the family says they have none.
func TestTheNoPrefixesLineOfTwoASesUsesThePlural(t *testing.T) {
	stage := testStage(t)
	var log bytes.Buffer
	stage.Log = &log
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,V4Only,v4.example\n"+
		"203.0.113.0,203.0.113.255,AS64502,V4Only,v4.example\n")
	got := run(stage, testFeed("ipv6", "enabled", "whois", "AS64500,AS64502"), "none")
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the run = %+v, want changed and no failure reason", got)
	}
	line := "feed ipv6:feed_v6: no_prefixes: AS64500, AS64502 have no IPv6 prefix; nothing of it is in the list\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
}
