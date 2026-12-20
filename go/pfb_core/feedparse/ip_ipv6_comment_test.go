package feedparse

import (
	"reflect"
	"testing"
)

// TestParseIPLineIPv6CommentIsNoPartOfTheAddress pins issue #5178: an IPv6 address, network or range gives the same entries with
// a comment behind it as without one, whatever the blanks between them.
func TestParseIPLineIPv6CommentIsNoPartOfTheAddress(t *testing.T) {
	cfg := IPConfig{VType: "_v6", PFType: "auto", FloorV4: "Disabled", FloorV6: "Disabled", Suppression: true}
	for _, tc := range []struct {
		text    string
		entries []string
	}{
		{"2606:4700::1", []string{"2606:4700::1"}},
		{"2606:4700::a", []string{"2606:4700::a"}},
		{"2606:4700::1111", []string{"2606:4700::1111"}},
		{"2606:4700:0:0:0:0:0:12", []string{"2606:4700::12"}},
		{"2606:4700::", []string{"2606:4700::"}},
		{"2606:4700::/32", []string{"2606:4700::/32"}},
		{"2606:4700::1/128", []string{"2606:4700::1/128"}},
		{"2606:4700::1-2606:4700::3", []string{"2606:4700::1/128", "2606:4700::2/127"}},
		{"2606:4700::8-2606:4700::f", []string{"2606:4700::8/125"}},
		// Dropped with and without a comment: loopback, a zone and an IPv4-mapped address.
		{"::1", nil},
		{"2606:4700::1%eth0", nil},
		{"::ffff:1.2.3.4", nil},
	} {
		want := ParseIPLine(tc.text+"\n", cfg)
		if !reflect.DeepEqual(want.Entries, tc.entries) {
			t.Errorf("%q: got entries %q, want %q", tc.text, want.Entries, tc.entries)
		}
		for _, blank := range []string{"", " ", "\t", "  ", " \t ", "\r", "\f", "\v", " \f\v\r", "              "} {
			for _, comment := range []string{"", "#", "# note", "# was 2606:4700::b", "# foo-bar"} {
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
