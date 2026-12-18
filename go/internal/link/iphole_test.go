package link

import (
	"strings"
	"testing"
)

// The iphole job takes a pfBlockerNG table of at most pf's 31 characters and a plain address of the table's family.
func TestIPHoleTargetTakesAPfBlockerNGTableAndAnAddressOfItsFamily(t *testing.T) {
	longest := "pfB_" + strings.Repeat("A", 24) + "_v4" // 31 characters
	for _, c := range []struct {
		table, address string
		want           bool
	}{
		{"pfB_Abuse_v4", "192.0.2.1", true},
		{"pfB_Deny_Aggregated_v6", "2001:db8::1", true},
		{longest, "192.0.2.1", true},
		{strings.Replace(longest, "A", "AA", 1), "192.0.2.1", false},
		{"pfB_Abuse_v4", "2001:db8::1", false},
		{"pfB_Abuse_v6", "192.0.2.1", false},
		{"pfB_Abuse_v6", "fe80::1%em0", false},
		{"pfB_Abuse_v6", "::ffff:192.0.2.1", false},
		{"pfB_Abuse_v4", "192.0.2.0/24", false},
		{"pfB_Abuse_v4", "", false},
		{"pfB_Abuse", "192.0.2.1", false},
		{"pfB_x;y_v4", "192.0.2.1", false},
		{"pfB_../x_v4", "192.0.2.1", false},
		{"crowdsec_v4", "192.0.2.1", false},
		{"", "192.0.2.1", false},
	} {
		if got := IPHoleTarget(c.table, c.address); got != c.want {
			t.Errorf("IPHoleTarget(%q, %q) = %v; want %v", c.table, c.address, got, c.want)
		}
	}
}
