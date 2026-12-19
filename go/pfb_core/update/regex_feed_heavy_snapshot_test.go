package update

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// The warning of a feed's regex cost says its rules are served: it is given only when the snapshot that serves them is
// written. A write that fails keeps the previous snapshot, and the Update reports that failure, not the feed's rules as
// served; the same feed beside a snapshot written is warned of.
func TestTheRegexCostWarningFollowsTheSnapshotWrite(t *testing.T) {
	t.Parallel()
	for _, written := range []bool{true, false} {
		s := dnsblTree(t)
		var log bytes.Buffer
		s.Log = &log
		s.Snapshot = filepath.Join(t.TempDir(), "dnsbl.snapshot")
		if !written {
			s.Snapshot = filepath.Join(t.TempDir(), "no such folder", "dnsbl.snapshot")
		}
		var many []string
		for i := range 1001 {
			many = append(many, fmt.Sprintf(`^many[0-9]x%d\.example$`, i))
		}
		stagedRegex(t, s, "Many", many)
		settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Many", "enabled", "deny"))})
		out, err := s.Build(context.Background(), DNSBLInput{Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		failed := false
		for _, issue := range out.Issues {
			failed = failed || issue.Code == "dnsbl_snapshot_failed"
		}
		if failed == written {
			t.Errorf("snapshot written %v: dnsbl_snapshot_failed reported %v; issues %+v", written, failed, out.Issues)
		}
		warned := heavyIssue(out.Issues, "Many") != nil
		logged := strings.Contains(log.String(), "all are still served")
		if warned != written || logged != written {
			t.Errorf("snapshot written %v: Many's cost warning given %v, logged %v; want %v", written, warned, logged, written)
		}
	}
}
