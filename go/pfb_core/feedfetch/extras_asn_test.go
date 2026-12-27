package feedfetch_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Scenario Outline: the ASN table is made before its database is published (issue #291)
// GIVEN an ASN database in service and a new one that was downloaded
// WHEN the table is made of the new one, or cannot be made of it
// THEN the new database is published, or the row fails and the one in service stays, so that the next download tries again.
func TestTheASNTableIsMadeBeforeItsDatabaseIsPublished(t *testing.T) {
	const old, new = "old", "new\x00\xab\xcd\xefMaxMind.com"
	port, _ := extrasPort(t, []byte(new), time.Time{})
	for _, tc := range []struct {
		name   string
		made   bool
		want   string
		reason string
	}{{"made", true, new, ""}, {"not made", false, old, "publication_failed"}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			live := filepath.Join(dir, "asn.mmdb")
			if err := os.WriteFile(live, []byte(old), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg := feedfetch.ExtrasConfig{DBDir: dir, ASNTable: func(_ context.Context, db string) bool {
				of, _ := os.ReadFile(db)
				in, _ := os.ReadFile(live)
				if string(of) != new || string(in) != old {
					t.Errorf("the table is made of %q while %q is in service, want the new one while the old one is", of, in)
				}
				return tc.made
			}}
			res := extrasFetcher().DownloadExtras(t.Context(), cfg, []feedfetch.Extra{{Kind: "asn",
				URL: "http://ipinfo.io:" + port + "/asn.mmdb?token=", Dir: dir, Download: "asn.mmdb", File: "asn.mmdb"}})
			if got, _ := os.ReadFile(live); string(got) != tc.want || res.OK != tc.made || res.Rows[0].Reason != tc.reason {
				t.Errorf("(ok, reason, database) = (%v, %q, %q), want (%v, %q, %q)", res.OK, res.Rows[0].Reason, got, tc.made, tc.reason, tc.want)
			}
		})
	}
}
