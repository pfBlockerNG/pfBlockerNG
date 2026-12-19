package update

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// A deny feed whose staged list is over a per-feed cap is reported as serving none of its regex rules: that is said only
// when the snapshot that leaves them out is written. A write that fails keeps the previous snapshot, which may serve them,
// and the Update reports that failure instead; the same feed beside a snapshot written is reported over the cap.
func TestTheRegexCapRefusalFollowsTheSnapshotWrite(t *testing.T) {
	t.Parallel()
	for _, written := range []bool{true, false} {
		s := dnsblTree(t)
		var log bytes.Buffer
		s.Log = &log
		s.Snapshot = filepath.Join(t.TempDir(), "dnsbl.snapshot")
		if !written {
			s.Snapshot = filepath.Join(t.TempDir(), "no such folder", "dnsbl.snapshot")
		}
		var over []string
		for i := range regexrules.REGEX_FEED_MAX_RULES + 1 {
			over = append(over, fmt.Sprintf(`^over[0-9]x%d\.example$`, i))
		}
		stagedRegex(t, s, "Over", over)
		settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Over", "enabled", "deny"))})
		out, err := s.Build(context.Background(), DNSBLInput{Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		failed, refused := false, false
		for _, issue := range out.Issues {
			failed = failed || issue.Code == "dnsbl_snapshot_failed"
			refused = refused || issue.Resource == "feed/dnsbl:Over" && issue.Code == "regex_cap_exceeded"
		}
		if failed == written {
			t.Errorf("snapshot written %v: dnsbl_snapshot_failed reported %v; issues %+v", written, failed, out.Issues)
		}
		logged := strings.Contains(log.String(), "[ DNSBL ] Over: ")
		if refused != written || logged != written {
			t.Errorf("snapshot written %v: Over's cap refusal reported %v, logged %v; want %v", written, refused, logged, written)
		}
	}
}
