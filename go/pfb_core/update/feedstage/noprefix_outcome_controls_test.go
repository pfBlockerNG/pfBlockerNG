package feedstage

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review B1 control (issue #4473): a run that reuses the empty list its last exclusive no-prefix run published
// still says nothing of the AS is in the list, as the list stands for this run's copy.
func TestARepeatedNoPrefixRunReusingItsEmptyListSaysNothingOfItIsInTheList(t *testing.T) {
	stage := testStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,V6Only,v6.example\n")
	feed := testFeed("ipv4", "enabled", "whois", "AS64500")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the first run = %+v, want changed", got)
	}
	var log bytes.Buffer
	stage.Log = &log
	got := run(stage, feed, "none")
	if got.Disposition != "unchanged" || got.Reason != "normalized_unchanged" {
		t.Fatalf("the second run = %+v, want unchanged as normalized_unchanged", got)
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; nothing of it is in the list\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
}
