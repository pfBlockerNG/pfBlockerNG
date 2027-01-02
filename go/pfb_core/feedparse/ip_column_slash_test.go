package feedparse

import (
	"slices"
	"testing"
)

func TestParseIPLineNetworkBeforeSlashColumn(t *testing.T) {
	const network = "198.51.100.0/24"
	for _, mode := range []string{"auto", "regex"} {
		t.Run(mode, func(t *testing.T) {
			cfg := IPConfig{VType: "_v4", PFType: mode, FloorV4: "Disabled", FloorV6: "Disabled"}
			for _, separator := range []string{",", ";", "\t", "|", "\"", "'"} {
				for _, column := range []string{"https://example.test/list", "2026/12/24", "a/b", "//"} {
					line := network + separator + column
					got := ParseIPLine(line, cfg)
					if !slices.Equal(got.Entries, []string{network}) || got.ParseFail != 0 {
						t.Errorf("%q: got entries %q with %d parse failures, want [%q] and zero failures", line, got.Entries, got.ParseFail, network)
					}
				}
			}
			for _, tc := range []struct {
				line string
				want []string
			}{
				{network + ",203.0.113.0/24", []string{network, "203.0.113.0/24"}},
				{network + ",http://192.0.2.1/list", []string{network, "192.0.2.1"}},
				{"198.051.100.000/24,a/b", []string{network}},
				{"198.51.100.1/32,a/b", []string{"198.51.100.1"}},
				{network + ",label", []string{network}},
				{network + ", https://example.test/list", []string{network}},
				{"198.51.100.1/1/path", []string{"198.51.100.1"}},
			} {
				got := ParseIPLine(tc.line, cfg)
				if !slices.Equal(got.Entries, tc.want) || got.ParseFail != 0 {
					t.Errorf("%q: got entries %q with %d parse failures, want %q and zero failures", tc.line, got.Entries, got.ParseFail, tc.want)
				}
			}
		})
	}
}

func TestParseIPLineAutoKeepsNetworkBeforeOtherRanges(t *testing.T) {
	cfg := IPConfig{VType: "_v4", PFType: "auto", FloorV4: "Disabled", FloorV6: "Disabled"}
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"198.51.100.0/24,a/b # previous range 203.0.113.0-203.0.113.255", []string{"198.51.100.0/24"}},
		{"198.51.100.0/24,a/b,203.0.113.0-203.0.113.255,192.0.2.1", []string{"198.51.100.0/24", "192.0.2.1"}},
		{"198.51.100.0/24,a/b,203.0.113.0 - 203.0.113.255,192.0.2.1", []string{"198.51.100.0/24", "192.0.2.1"}},
		{"198.51.100.0/24,a/b # previous range 203.0.113.0 - 203.0.113.255", []string{"198.51.100.0/24"}},
		{"198.51.100.0/24,a/b,tag:203.0.113.0-203.0.113.255", []string{"198.51.100.0/24"}},
		{"198.51.100.0/24,a/b,203.0.113.1 - 192.0.2.0/24", []string{"198.51.100.0/24", "203.0.113.1", "192.0.2.0/24"}},
		{"198.51.100.0/24,a/b,203.0.113.1-192.0.2.0/24", []string{"198.51.100.0/24", "203.0.113.1", "192.0.2.0/24"}},
		{"198.51.100.0/24,a/b,203.0.113.0-203.0.113.255/list", []string{"198.51.100.0/24"}},
		{"198.51.100.0/24,a/b,203.0.113.0 - 203.0.113.255/1/path,192.0.2.1", []string{"198.51.100.0/24", "192.0.2.1"}},
		{"note/a,198.51.100.0-198.51.100.255,x/y", []string{"198.51.100.0/24"}},
	} {
		got := ParseIPLine(tc.line, cfg)
		if !slices.Equal(got.Entries, tc.want) || got.ParseFail != 0 {
			t.Errorf("%q: got entries %q with %d parse failures, want %q and zero failures", tc.line, got.Entries, got.ParseFail, tc.want)
		}
	}
}

func TestParseIPLineBlankBeforeSlashColumn(t *testing.T) {
	const line = "198.51.100.0/24 ,https://192.0.2.1/list"
	for _, tc := range []struct {
		mode string
		want []string
	}{
		{"auto", []string{"198.51.100.0/24"}},
		{"regex", []string{"198.51.100.0/24", "192.0.2.1"}},
	} {
		cfg := IPConfig{VType: "_v4", PFType: tc.mode, FloorV4: "Disabled", FloorV6: "Disabled"}
		got := ParseIPLine(line, cfg)
		if !slices.Equal(got.Entries, tc.want) || got.ParseFail != 0 {
			t.Errorf("%s: got entries %q with %d parse failures, want %q and zero failures", tc.mode, got.Entries, got.ParseFail, tc.want)
		}
	}
}

func TestParseIPLineAutoAddressWithPathBeforeSlashColumn(t *testing.T) {
	cfg := IPConfig{VType: "_v4", PFType: "auto", FloorV4: "Disabled", FloorV6: "Disabled"}
	got := ParseIPLine("198.51.100.1/1/path,https://192.0.2.1/list", cfg)
	if want := []string{"198.51.100.1"}; !slices.Equal(got.Entries, want) || got.ParseFail != 0 {
		t.Errorf("got entries %q with %d parse failures, want %q and zero failures", got.Entries, got.ParseFail, want)
	}
}
