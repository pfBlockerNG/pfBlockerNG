package feedparse

import (
	"reflect"
	"strings"
	"testing"
)

// TestParseIPLineIPv6CommentIsNoPartOfTheAddress pins issue #5178: an IPv6 address, network or range gives the same entries with
// a comment behind it as without one, whatever the blanks between them.
func TestParseIPLineIPv6CommentIsNoPartOfTheAddress(t *testing.T) {
	cfg := IPConfig{VType: "_v6", PFType: "auto", FloorV4: "Disabled", FloorV6: "Disabled", ReservedFilter: true}
	for _, tc := range []struct {
		text    string
		entries []string
	}{
		{"2606:4700::1", []string{"2606:4700::1"}},
		{"2606:4700::a", []string{"2606:4700::a"}},
		{"2606:4700::1e1", []string{"2606:4700::1e1"}},
		{"2606:4700::1111", []string{"2606:4700::1111"}},
		{"2606:4700:0:0:0:0:0:12", []string{"2606:4700::12"}},
		{"2606:4700::", []string{"2606:4700::"}},
		{"2606:4700::/32", []string{"2606:4700::/32"}},
		{"2606:4700::1/128", []string{"2606:4700::1/128"}},
		{"2606:4700::1-2606:4700::3", []string{"2606:4700::1/128", "2606:4700::2/127"}},
		{"2606:4700::8-2606:4700::f", []string{"2606:4700::8/125"}},
		{"2606:4700::1 - 2606:4700::3", []string{"2606:4700::1/128", "2606:4700::2/127"}},
		{"2606:4700::8\t-\f2606:4700::f", []string{"2606:4700::8/125"}},
		{"2606:4700::8\u00a0-\u00a02606:4700::f", []string{"2606:4700::8/125"}},
		// Dropped with and without a comment: loopback and an IPv4-mapped address.
		{"::1", nil},
		{"::ffff:1.2.3.4", nil},
	} {
		want := ParseIPLine(tc.text+"\n", cfg)
		if !reflect.DeepEqual(nilToEmpty(want.Entries), nilToEmpty(tc.entries)) {
			t.Errorf("%q: got entries %q, want %q", tc.text, want.Entries, tc.entries)
		}
		for _, blank := range []string{"", " ", "\t", "  ", " \t ", "\r", "\f", "\v", " \f\v\r", "              ", "\u00a0", " \u2003"} {
			for _, comment := range []string{"", "#", "# note", "# was 2606:4700::b", "# foo-bar", "; note", "; foo-bar", "// note", "// foo-bar"} {
				// '/32//' is no network to the extraction (it gives the host on devel too), so a prefix is not compared without a blank.
				if blank == "" && (comment == "" || comment[0] == '/' && strings.Contains(tc.text, "/")) {
					continue
				}
				line := tc.text + blank + comment + "\n"
				got := ParseIPLine(line, cfg)
				if !reflect.DeepEqual(got.Entries, want.Entries) || got.Suppressed != want.Suppressed || got.ParseFail != want.ParseFail {
					t.Errorf("%q: got entries %q, suppressed %v, %d failed; want %q, %v, %d as without the comment",
						line, got.Entries, got.Suppressed, got.ParseFail, want.Entries, want.Suppressed, want.ParseFail)
				}
			}
		}
	}
}

// TestParseIPLineIPv6Hyphen pins what a hyphen means on an IPv6 line: the whole line, up to a comment, is a range only between two
// addresses without a zone or an IPv4 tail; any other line is parsed on for its addresses.
func TestParseIPLineIPv6Hyphen(t *testing.T) {
	for _, tc := range []struct {
		line       string
		auto, regx []string
	}{
		{"2606:4700::1 foo-bar", []string{"2606:4700::1"}, []string{"2606:4700::1"}},
		{"2606:4700::1 - example", []string{"2606:4700::1"}, []string{"2606:4700::1"}},
		{"2606:4700::8\u00a0-2606:4700::f ; note", []string{"2606:4700::8/125"}, []string{"2606:4700::8/125"}},
		{"2606:4700::1-2606:4700::x", []string{"2606:4700::1"}, []string{"2606:4700::1"}},
		{"2606:4700::1-2606:4700::3 // 2606:4700::8-2606:4700::f", []string{"2606:4700::1/128", "2606:4700::2/127"}, []string{"2606:4700::1/128", "2606:4700::2/127"}},
		{"2606:4700::1-2606:4700::3 ; 2606:4700::c", []string{"2606:4700::1/128", "2606:4700::2/127"}, []string{"2606:4700::1/128", "2606:4700::2/127"}},
		{"2606:4700::1 - 2a00:1450:4001::5 - malware c2", []string{"2606:4700::1", "2a00:1450:4001::5"}, []string{"2606:4700::1", "2a00:1450:4001::5"}},
		// A range inside a line is not read: its ends are addresses of the line.
		{"net 2606:4700::8-2606:4700::f foo", []string{"2606:4700::8", "2606:4700::f"}, []string{"2606:4700::8", "2606:4700::f"}},
		{"2606:4700::8-2606:4700::f, 2606:4700::1", []string{"2606:4700::8", "2606:4700::f", "2606:4700::1"}, []string{"2606:4700::8", "2606:4700::f", "2606:4700::1"}},
		{"2606:4700::8-2606:4700::f/64", []string{"2606:4700::8", "2606:4700::f/64"}, []string{"2606:4700::8", "2606:4700::f/64"}},
		{"2606:4700::8-2606:4700::f # was 2606:4700::1-2606:4700::2", []string{"2606:4700::8/125"},
			[]string{"2606:4700::8", "2606:4700::f", "2606:4700::1", "2606:4700::2"}},
		// isIPAddrV6 takes "-0" as a number.
		{"2606:4700::8-2606:4700::-0", []string{"2606:4700::8", "2606:4700::"}, []string{"2606:4700::8", "2606:4700::"}},
		// ipRangeToSubnets misreads an end with a zone or an IPv4 tail.
		{"1:2:3:4:5:6:7:8-2606:4700::1%eth0 ; foo-bar", []string{"1:2:3:4:5:6:7:8"}, []string{"1:2:3:4:5:6:7:8"}},
		{"2606:4700::102:304-2606:4700::1.2.3.9", []string{"2606:4700::102:304", "2606:4700::102:309"}, []string{"2606:4700::102:304", "2606:4700::102:309"}},
		// A range that gives a network the list cannot take, and a line with a NUL, are parsed on.
		{"+1::1-+1::1", []string{"1::1"}, []string{"1::1"}},
		{"2606:4700::1-2606:4700::3\x00", []string{"2606:4700::1", "2606:4700::3"}, []string{"2606:4700::1", "2606:4700::3"}},
	} {
		for pftype, want := range map[string][]string{"auto": tc.auto, "regex": tc.regx} {
			got := ParseIPLine(tc.line+"\n", IPConfig{VType: "_v6", PFType: pftype, FloorV4: "Disabled", FloorV6: "Disabled", ReservedFilter: true})
			if !reflect.DeepEqual(got.Entries, want) {
				t.Errorf("%s %q: got entries %q, want %q", pftype, tc.line, got.Entries, want)
			}
		}
	}
}
