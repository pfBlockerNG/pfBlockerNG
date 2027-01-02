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
