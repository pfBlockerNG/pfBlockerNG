package pfbtable

import (
	"strings"
	"testing"
)

func TestFamilyReadsAPfBlockerNGTableName(t *testing.T) {
	for _, c := range []struct {
		table  string
		v6, ok bool
	}{
		{"pfB_Abuse_v4", false, true},
		{"pfB_Deny_Aggregated_v6", true, true},
		{"pfB_" + strings.Repeat("A", 24) + "_v4", false, true}, // 31 characters
		{"pfB_" + strings.Repeat("A", 25) + "_v4", false, false},
		{"pfB_Abuse", false, false},
		{"pfB_Abuse_v5", false, false},
		{"crowdsec_v4", false, false},
		{"pfB_x;y_v4", false, false},
		{"pfB_x-y_v6", false, false},
		{"", false, false},
	} {
		if v6, ok := Family(c.table); v6 != c.v6 || ok != c.ok {
			t.Errorf("Family(%q) = %v, %v; want %v, %v", c.table, v6, ok, c.v6, c.ok)
		}
	}
}
