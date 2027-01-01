package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// GIVEN a Deny group with two addresses, one of which an Exempt group holds too WHEN an Update builds the lists and HAProxy asks THEN it is told
// that the exempted address is not blocked and that the other one is; and an exempted address that CrowdSec bans is blocked all the same, as an
// Exempt group opens the Deny lists and nothing of CrowdSec (#6822).
func TestAnExemptGroupLetsAClientThroughHAProxyUnlessCrowdSecBansIt(t *testing.T) {
	db := t.TempDir()
	sets := update.IPSets{FeedDirs: map[string]string{}, Folders: map[string]string{}, StateDir: filepath.Join(db, "state"), Store: resources.Open(t.TempDir())}
	for _, dir := range []string{"feeds", "deny", "permit", "match", "native", "state"} {
		if err := os.Mkdir(filepath.Join(db, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		sets.Folders[dir] = filepath.Join(db, dir)
	}
	sets.FeedDirs["ipv4"], sets.FeedDirs["ipv6"] = filepath.Join(db, "feeds"), filepath.Join(db, "feeds")
	feed := func(id, text string) map[string]any {
		writeFile(t, filepath.Join(db, "feeds", id+".parsed.ip"), text)
		return map[string]any{"id": id, "name": strings.TrimSuffix(id, "_v4"), "state": "enabled", "url": "https://example.org/" + id, "format": "auto"}
	}
	group := func(name, action, class, feed string) map[string]any {
		return map[string]any{"name": name, "action": action, "listClass": class, "entries": []any{map[string]any{"kind": "feed", "ref": feed, "enabled": true}}}
	}
	settings := map[string]map[string]any{"policy/ip": {}, "ingest": {"reservedFilter": true}, "feeds/ipv6": {"feeds": []any{}, "groups": []any{}},
		"feeds/ipv4": {"feeds": []any{feed("Bad_v4", "192.0.2.1\n192.0.2.2\n"), feed("Ours_v4", "192.0.2.1\n")},
			"groups": []any{group("Block", "Deny_Both", "deny", "Bad_v4"), group("Free", "Exempt", "none", "Ours_v4")}}}
	if out, err := sets.Build(context.Background(), update.IPInput{Settings: settings}); err != nil || len(out.Issues) > 0 {
		t.Fatalf("the sets are not built: %+v, %v", out.Issues, err)
	}
	eng, _, _ := spoaOver(t, db, &csBackend{values: spoaWith("")})
	eng.Reload()
	if got := spoaBlock(t, eng, "192.0.2.2", ""); got != "pfB_Block_v4" {
		t.Errorf("192.0.2.2 of the Deny group alone is blocked by %q, want pfB_Block_v4", got)
	}
	if got := spoaBlock(t, eng, "192.0.2.1", ""); got != "" {
		t.Errorf("192.0.2.1 of the Exempt group is blocked by %q, want it let in", got)
	}
	// CrowdSec bans what no Permit alias before it has: it is asked about the exempted address as about one in no list.
	asked, listsBan, permitted := false, false, false
	eng.crowdSec = func(_ context.Context, _ netip.Addr, _ spoa.Message, ban, permit bool) ([]spoa.Action, bool) {
		asked, listsBan, permitted = true, ban, permit
		return nil, !permit
	}
	if _, blocked, _ := eng.Handle(context.Background(), []spoa.Message{{Name: "pfb-check", Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("192.0.2.1"))}}}}); !blocked {
		t.Error("an address of an Exempt group that CrowdSec bans is let in")
	}
	if !asked || listsBan || permitted {
		t.Errorf("CrowdSec is asked about the exempted address: %t, told that the lists ban it: %t, that a Permit alias has it: %t; want true, false, false", asked, listsBan, permitted)
	}
}
