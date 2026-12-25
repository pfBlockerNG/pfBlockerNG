package update

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// catalogEnv has the Update, which runs as this binary, find a feeds catalog whose IPv4 feed "moved" is at the variable's address.
const catalogEnv = "PFB_CORE_TEST_CATALOG_FEED"

// A variable, as the worker runs in an init function.
var _ = func() bool {
	if url := os.Getenv(catalogEnv); url != "" {
		feedbundle.InstalledCatalog = func(string, string) feedbundle.Catalog {
			return feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{"ipv4": {"moved": {URL: url}}}}
		}
	}
	return true
}()

// WHEN a feed takes its source from the catalog, and the catalog has moved it, THEN an Update downloads it from there, and asks the
// address stored with the feed for nothing (#5692).
func TestAnUpdateDownloadsAFeedFromWhereTheCatalogHasIt(t *testing.T) {
	c := e2eCaseNamed(t, "both_first_run_then_unchanged_then_changed")
	var snap bytes.Buffer
	if err := json.Compact(&snap, c.Expect[0].Snapshot); err != nil {
		t.Fatal(err)
	}
	const stored = `"url":"{{FEEDS}}/e2e1_v4a"`
	if n := strings.Count(snap.String(), stored); n != 1 {
		t.Fatalf("the corpus snapshot holds %s %d times, want once", stored, n)
	}
	c.Expect[0].Snapshot = json.RawMessage(strings.Replace(snap.String(), stored,
		`"url":"{{FEEDS}}/former","catalogFeed":"moved","catalogSource":true`, 1))
	sb := newE2ESandbox(t, c, "")
	t.Setenv(catalogEnv, sb.server.URL+"/e2e1_v4a")
	if err := sb.run(t, c, 0); err != nil {
		t.Fatalf("the Update: %v\n%s", err, logText(t, sb.log))
	}
	sb.mu.Lock()
	asked := strings.Join(sb.auth, "\n")
	sb.mu.Unlock()
	if !strings.Contains(asked, "/e2e1_v4a ") || strings.Contains(asked, "/former") {
		t.Errorf("the Update asked for\n%s\nwant the catalog's /e2e1_v4a and never /former", asked)
	}
}
