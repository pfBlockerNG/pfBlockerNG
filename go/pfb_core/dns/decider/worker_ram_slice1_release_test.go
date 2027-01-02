package decider

import (
	"io"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestParseEntryZeroAllocs(t *testing.T) {
	if allocs := testing.AllocsPerRun(100, func() {
		_, _ = parseEntry("ads.tracker.example.com")
		_, _ = parseEntry("0.0.0.0 tracker.example.org")
		_, _ = parseEntry("198.51.100.23")
		_, _ = parseEntry("# comment")
	}); allocs != 0 {
		t.Errorf("parseEntry allocated %.1f times per run, want 0", allocs)
	}
}

func TestStreamTablesReleaseFlag(t *testing.T) {
	settings := newModuleSettings("")
	set := dnsbl.Set{
		BuiltinLogFlag: "1",
		Top1mEnabled:   true,
		Top1m:          []string{"popular.example"},
		Feeds: []dnsbl.Feed{
			{Name: "F1", Group: "G1", LogFlag: "1", Top1m: true, Rows: []string{
				"exact.example",
				"popular.example",
				"||zone.example^",
			}},
			{Name: "Allow", Group: "GA", LogFlag: "1", Mode: "permit", Rows: []string{
				"ok.zone.example",
			}},
		},
	}

	sKeep, err := snapshotFromSet(set, &settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := streamTables(&countWriter{w: io.Discard}, sKeep, nil, false); err != nil {
		t.Fatalf("streamTables(release=false): %v", err)
	}
	if sKeep.dataDB == nil || sKeep.zoneDB == nil || sKeep.top1mSpared == nil || sKeep.whiteDB == nil || sKeep.top1m == nil {
		t.Fatalf("streamTables(release=false) cleared maps: data=%v zone=%v spared=%v white=%v top1m=%v",
			sKeep.dataDB == nil, sKeep.zoneDB == nil, sKeep.top1mSpared == nil, sKeep.whiteDB == nil, sKeep.top1m == nil)
	}

	sRelease, err := snapshotFromSet(set, &settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := streamTables(&countWriter{w: io.Discard}, sRelease, nil, true); err != nil {
		t.Fatalf("streamTables(release=true): %v", err)
	}
	if sRelease.dataDB != nil || sRelease.zoneDB != nil || sRelease.top1mSpared != nil || sRelease.whiteDB != nil || sRelease.top1m != nil {
		t.Fatalf("streamTables(release=true) retained maps: data=%v zone=%v spared=%v white=%v top1m=%v",
			sRelease.dataDB != nil, sRelease.zoneDB != nil, sRelease.top1mSpared != nil, sRelease.whiteDB != nil, sRelease.top1m != nil)
	}
}

func TestEstimateTableHints(t *testing.T) {
	if d, z, w := estimateTableHints(nil); d != 0 || z != 0 || w != 0 {
		t.Errorf("empty feeds = (%d, %d, %d), want (0, 0, 0)", d, z, w)
	}

	wildRows := make([]string, 200)
	for i := range wildRows {
		wildRows[i] = "||zone.example^"
	}
	if d, z, w := estimateTableHints([]dnsbl.Feed{{Name: "wild", Rows: wildRows}}); d != 0 || z != 200 || w != 0 {
		t.Errorf("all-wildcard feed = (%d, %d, %d), want (0, 200, 0)", d, z, w)
	}

	// Duplicate feed name: last body wins (matching build()).
	dup := []dnsbl.Feed{
		{Name: "same", Rows: make([]string, 1000)},
		{Name: "same", Rows: []string{"a.example", "b.example"}},
	}
	if d, z, w := estimateTableHints(dup); d != 2 || z != 0 || w != 0 {
		t.Errorf("duplicate feed name = (%d, %d, %d), want (2, 0, 0)", d, z, w)
	}

	// Regex content is not counted; tlds content goes to zone (deny) or white (permit).
	typed := []dnsbl.Feed{
		{Name: "rx", Content: "regex", Rows: []string{"1 ^foo$"}},
		{Name: "tld-deny", Content: "tlds", Rows: []string{"zip", "mov"}},
		{Name: "tld-allow", Content: "tlds", Mode: "permit", Rows: []string{"org"}},
	}
	if d, z, w := estimateTableHints(typed); d != 0 || z != 2 || w != 1 {
		t.Errorf("typed feeds = (%d, %d, %d), want (0, 2, 1)", d, z, w)
	}

	// Sorted mixed feed: comments + plain + ||zone^ + @@||allow^ are all sampled proportionally.
	var mixed []string
	for range 32 {
		mixed = append(mixed, "# comment")
	}
	for range 128 {
		mixed = append(mixed, "host.example")
	}
	for range 64 {
		mixed = append(mixed, "||zone.example^")
	}
	for range 32 {
		mixed = append(mixed, "@@||allow.example^")
	}
	d, z, w := estimateTableHints([]dnsbl.Feed{{Name: "mixed", Rows: mixed}})
	if d == 0 || z == 0 || w == 0 {
		t.Errorf("mixed sorted feed = (%d, %d, %d), want all non-zero", d, z, w)
	}
}
