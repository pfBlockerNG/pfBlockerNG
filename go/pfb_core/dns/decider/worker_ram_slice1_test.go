package decider

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestHostValidationZeroAllocs(t *testing.T) {
	if allocs := testing.AllocsPerRun(100, func() {
		_ = dnsblIsIpv4("192.0.2.1")
		_ = dnsblIsIpv4("ads.tracker.example.com")
		_ = dnsblIsIpv4("1.2.3")
		_ = dnsblIsIpv4("256.0.0.1")
		_ = dnsblIsIpv4("01.2.3.4")
	}); allocs != 0 {
		t.Errorf("dnsblIsIpv4 allocated %.1f times per run, want 0", allocs)
	}

	if allocs := testing.AllocsPerRun(100, func() {
		_ = dnsblIsNumericHost("ads.tracker.example.com")
		_ = dnsblIsNumericHost("foo.123")
		_ = dnsblIsNumericHost("foo.123.")
		_ = dnsblIsNumericHost("foo.0x1a")
		_ = dnsblIsNumericHost("foo.0X1A")
		_ = dnsblIsNumericHost("2001:db8::1")
	}); allocs != 0 {
		t.Errorf("dnsblIsNumericHost allocated %.1f times per run, want 0", allocs)
	}

	label63 := strings.Repeat("a", 63) + ".example"
	label64 := strings.Repeat("a", 64) + ".example"
	if allocs := testing.AllocsPerRun(100, func() {
		_ = dnsblWithinWireCaps("ads.tracker.example.com")
		_ = dnsblWithinWireCaps(label63)
		_ = dnsblWithinWireCaps(label64)
		_ = dnsblWithinWireCaps("bücher.example")
	}); allocs != 0 {
		t.Errorf("dnsblWithinWireCaps allocated %.1f times per run, want 0", allocs)
	}

	if allocs := testing.AllocsPerRun(100, func() {
		_, _ = normaliseVerdict("ads.tracker.example.com", false)
		_, _ = normaliseVerdict("sub.host-1.example.org", false)
		_, _ = normaliseVerdict("bad..example", false)
		_, _ = normaliseVerdict("198.51.100.23", false)
		_, _ = normaliseVerdict("singlelabel", true)
	}); allocs != 0 {
		t.Errorf("normaliseVerdict allocated %.1f times per run, want 0", allocs)
	}
}

func TestHostValidationEdgeCases(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false},
		{".", false},
		{"..", false},
		{"0.0.0.0", true},
		{"255.255.255.255", true},
		{"192.0.2.1", true},
		{"256.0.0.1", false},
		{"01.2.3.4", false},
		{"1.02.3.4", false},
		{"1.2.3", false},
		{"1.2.3.4.5", false},
		{"1.2.3.", false},
		{".1.2.3", false},
		{"1.2..4", false},
		{"1.2.3.4a", false},
		{"1234.1.1.1", false},
	} {
		if got := dnsblIsIpv4(tc.in); got != tc.want {
			t.Errorf("dnsblIsIpv4(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false},
		{".", false},
		{"..", false},
		{"123", true},
		{"123.", true},
		{"123..", false},
		{"a.123", true},
		{"a.123.", true},
		{"a.123..", false},
		{"a.123.com", false},
		{"0x", true},
		{"0X", true},
		{"a.0x1a", true},
		{"a.0X1F.", true},
		{"a.0x1g", false},
		{"2001:db8::1", false},
		{"foo:123", false},
		{"example.com", false},
	} {
		if got := dnsblIsNumericHost(tc.in); got != tc.want {
			t.Errorf("dnsblIsNumericHost(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	max253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	over254 := max253 + "e"
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", true},
		{"dots", "..a..", true},
		{"ascii63", strings.Repeat("a", 63) + ".example", true},
		{"ascii64", strings.Repeat("a", 64) + ".example", false},
		{"rune63", strings.Repeat("é", 63) + ".example", true},
		{"rune64", strings.Repeat("é", 64) + ".example", false},
		{"wire253", max253, true},
		{"wire254", over254, false},
	} {
		if got := dnsblWithinWireCaps(tc.in); got != tc.want {
			t.Errorf("dnsblWithinWireCaps(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		in       string
		singleOk bool
		wantDom  string
		wantBkt  string
	}{
		{"EXAMPLE.COM", false, "example.com", ""},
		{"  .Example.Com.  ", false, "example.com", ""},
		{"XN--BCHER-KVA.EXAMPLE", false, "xn--bcher-kva.example", ""},
		{"-edge-.example", false, "-edge-.example", ""},
		{"---.example", false, "", "shape"},
		{"a..b.example", false, "", "shape"},
		{"singlelabel", false, "", "shape"},
		{"singlelabel", true, "singlelabel", ""},
		{"198.51.100.23", false, "198.51.100.23", ""},
		{"host.123", false, "", "shape"},
		{"host.0x1a", false, "", "shape"},
		{strings.Repeat("a", 64) + ".example", false, "", "wire_cap"},
		{"bad_char!.example", false, "", "shape"},
	} {
		dom, bkt := normaliseVerdict(tc.in, tc.singleOk)
		if dom != tc.wantDom || bkt != tc.wantBkt {
			t.Errorf("normaliseVerdict(%q, %v) = (%q, %q), want (%q, %q)", tc.in, tc.singleOk, dom, bkt, tc.wantDom, tc.wantBkt)
		}
	}
}

func TestWriteSnapshotMultiLayerSequentialParity(t *testing.T) {
	dns, policy := coretest.Settings()
	baseSet := dnsbl.Set{
		BuiltinLogFlag: "1",
		Top1mEnabled:   true,
		Top1m:          []string{"popular.example"},
		Feeds: []dnsbl.Feed{
			{Name: "BaseExact", Group: "DNSBL_Base", LogFlag: "1", Top1m: true, Rows: []string{
				"base-exact.example",
				"popular.example",
				"||base-zone.example^",
				"||cond.example^$denyallow=ok.cond.example",
				"/^base-rx-[0-9]+\\.example$/",
			}},
			{Name: "BaseAllow", Group: "DNSBL_Allow", LogFlag: "1", Mode: "permit", Rows: []string{
				"allow.base-zone.example",
			}},
		},
	}
	layerAlpha := Layer{
		ID:     "p.alpha",
		DNS:    dns,
		Policy: policy,
		Off:    FeatureSafeSearch,
		Set: dnsbl.Set{
			BuiltinLogFlag: "1",
			Top1mEnabled:   true,
			Top1m:          []string{"alpha-top.example"},
			Feeds: []dnsbl.Feed{
				{Name: "AlphaFeed", Group: "DNSBL_Alpha", LogFlag: "2", Top1m: true, Rows: []string{
					"alpha-exact.example",
					"alpha-top.example",
					"||alpha-zone.example^",
					"/^alpha-rx-[0-9]+\\.example$/",
				}},
			},
		},
	}
	layerZeta := Layer{
		ID:     "p.zeta",
		DNS:    dns,
		Policy: policy,
		Off:    FeatureTop1m,
		Set: dnsbl.Set{
			BuiltinLogFlag: "1",
			Feeds: []dnsbl.Feed{
				{Name: "ZetaFeed", Group: "DNSBL_Zeta", LogFlag: "3", Rows: []string{
					"zeta-exact.example",
					"/^base-rx-[0-9]+\\.example$/", // duplicate of Baseline pattern in different group
					"/^zeta-rx-[0-9]+\\.example$/",
				}},
			},
		},
	}
	layerBypass := Layer{
		ID:     "p.bypass",
		Bypass: true,
	}

	// Pass layers in non-sorted order to verify deterministic sorted fileLayers ordering.
	policies := Policies{
		Clients: []byte(`{"version":1}`),
		Layers:  []Layer{layerZeta, layerBypass, layerAlpha},
	}

	dir := t.TempDir()
	path1 := filepath.Join(dir, "s1.snapshot")
	path2 := filepath.Join(dir, "s2.snapshot")
	regexes1, err := WriteSnapshot(path1, baseSet, dns, policy, policies)
	if err != nil {
		t.Fatalf("WriteSnapshot(1): %v", err)
	}
	regexes2, err := WriteSnapshot(path2, baseSet, dns, policy, policies)
	if err != nil {
		t.Fatalf("WriteSnapshot(2): %v", err)
	}
	if regexes1 != regexes2 {
		t.Fatalf("regexes mismatch across identical builds: %d vs %d", regexes1, regexes2)
	}
	// Baseline has 1 regex; alpha adds 1; zeta adds 2 (different groupOwner than Baseline).
	if regexes1 != 4 {
		t.Fatalf("WriteSnapshot regexes = %d, want 4", regexes1)
	}

	raw1, err := os.ReadFile(path1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("WriteSnapshot output is not deterministic across identical runs")
	}

	loaded, err := loadSnapshotFile(path1)
	if err != nil {
		t.Fatalf("loadSnapshotFile: %v", err)
	}
	defer loaded.backing.release()

	if len(loaded.layers) != 3 {
		t.Fatalf("loaded layers count = %d, want 3", len(loaded.layers))
	}
	if loaded.layers["p.bypass"] != nil {
		t.Fatalf("p.bypass layer = %v, want nil", loaded.layers["p.bypass"])
	}
	alpha := loaded.layers["p.alpha"]
	zeta := loaded.layers["p.zeta"]
	if alpha == nil || zeta == nil {
		t.Fatalf("missing non-bypass layers: alpha=%v zeta=%v", alpha, zeta)
	}
	if alpha.off != FeatureSafeSearch {
		t.Errorf("p.alpha off = %v, want %v", alpha.off, FeatureSafeSearch)
	}
	if zeta.off != FeatureTop1m {
		t.Errorf("p.zeta off = %v, want %v", zeta.off, FeatureTop1m)
	}
	if loaded.listed.dataEntry("base-exact.example") == nil {
		t.Errorf("baseline missing base-exact.example")
	}
	if loaded.listed.zoneEntry("base-zone.example") == nil {
		t.Errorf("baseline missing base-zone.example")
	}
	if _, ok := loaded.listed.allow("allow.base-zone.example"); !ok {
		t.Errorf("baseline missing allow.base-zone.example")
	}
	if loaded.listed.sparedEntry("popular.example") == nil {
		t.Errorf("baseline missing top1mSpared popular.example")
	}
	if alpha.listed.dataEntry("alpha-exact.example") == nil {
		t.Errorf("p.alpha missing alpha-exact.example")
	}
	if alpha.listed.sparedEntry("alpha-top.example") == nil {
		t.Errorf("p.alpha missing top1mSpared alpha-top.example")
	}
	if zeta.listed.dataEntry("zeta-exact.example") == nil {
		t.Errorf("p.zeta missing zeta-exact.example")
	}
	if loaded.regexes() != regexes1 {
		t.Errorf("loaded.regexes() = %d, want %d", loaded.regexes(), regexes1)
	}
}
