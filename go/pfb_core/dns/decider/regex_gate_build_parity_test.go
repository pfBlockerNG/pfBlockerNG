package decider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// heavyRule is a rule of 4,999 instructions, under the program cap.
const heavyRule = `(?:\w?){1000}(?:\w?){1000}(?:\w?){498}!`

// ordinaryRule is the i-th of a run of distinct ordinary rules no domain can stand for.
func ordinaryRule(i int) string { return fmt.Sprintf(`^ad[0-9]x%d\.example$`, i) }

// gateAndBuildCharges is what the RAM gate charges set's regex rules, and the charge of the rules the build serves (each
// table's, the Regex List's included), with the default settings.
func gateAndBuildCharges(t *testing.T, set dnsbl.Set) (gate, build uint64) {
	t.Helper()
	bldCaptureLog(t)
	dns, policy := coretest.Settings()
	settings, tables, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	retained, entries := snapshotRetainedBytes(set, nil, settings.regexCap, 1<<62)
	s, err := snapshotFromSet(set, settings, tables.userRegexDB)
	if err != nil {
		t.Fatal(err)
	}
	for _, db := range []*regexDB{s.regexDB, s.allowRegexDB, s.userRegexDB, s.userAllowRegexDB} {
		for _, entry := range db.items() {
			build += regexrules.RetainedBytes(strings.TrimPrefix(entry.re.String(), "(?is)"), false)
		}
	}
	return retained - uint64(entries)*RELOAD_BYTES_PER_ENTRY, build
}

// The RAM gate charges the rules the build serves, and a rule a feed's $badfilter prunes in neither: feed F's nine
// heavy rules (within the feed's instruction ceiling, as is every feed below) are pruned by a $badfilter in F or in
// another feed G; a Custom_List's $badfilter prunes nothing, and a feed's never prunes a Custom_List's rule; an allow's
// $badfilter prunes allows only.
func TestTheRAMGateChargesTheRulesTheBuildServesAfterABadfilter(t *testing.T) {
	heavy := func(prefix string, n int) []string {
		rows := make([]string, n)
		for i := range rows {
			rows[i] = prefix + "/" + heavyRule + "/"
		}
		return rows
	}
	big := func(prefix string, n int) []string {
		rows := make([]string, n)
		for i := range rows {
			rows[i] = prefix + "/" + ordinaryRule(i) + "/"
		}
		return rows
	}
	join := func(parts ...[]string) []string {
		var rows []string
		for _, part := range parts {
			rows = append(rows, part...)
		}
		return rows
	}
	badfilter := "/" + heavyRule + "/$badfilter"
	for name, feeds := range map[string][]dnsbl.Feed{
		"a $badfilter in the feed": {
			{Name: "F", Group: "DNSBL_F", LogFlag: "1", Rows: join(heavy("", 9), []string{badfilter}, big("", 100))},
		},
		"a $badfilter in another feed": {
			{Name: "F", Group: "DNSBL_F", LogFlag: "1", Rows: join(heavy("", 9), big("", 100))},
			{Name: "G", Group: "DNSBL_G", LogFlag: "1", Rows: []string{badfilter}},
		},
		"a Custom_List's $badfilter prunes nothing": {
			{Name: "F", Group: "DNSBL_F", LogFlag: "1", Rows: join(heavy("", 9), big("", 100))},
			{Name: "F_custom", Group: "DNSBL_F", LogFlag: "1", Provenance: "user", Rows: []string{badfilter}},
		},
		"a feed's $badfilter never prunes a Custom_List's rule": {
			{Name: "G", Group: "DNSBL_G", LogFlag: "1", Rows: []string{badfilter}},
			{Name: "U_custom", Group: "DNSBL_U", LogFlag: "1", Provenance: "user", Rows: join(heavy("", 9), big("", 100))},
		},
		"an allow's $badfilter prunes allows only": {
			{Name: "F", Group: "DNSBL_F", LogFlag: "1", Rows: join(heavy("", 4), heavy("@@", 4), []string{"@@" + badfilter},
				big("", 100), big("@@", 100))},
		},
	} {
		set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: feeds}
		gate, build := gateAndBuildCharges(t, set)
		if build == 0 || gate != build {
			t.Errorf("%s: the gate charges %d bytes, the rules the build serves %d; want the same rules charged", name, gate, build)
		}
	}
}

// The rule set of each case above differs from the one without the $badfilter, so the test above checks the prune, not
// only two empty sets: with the $badfilter the build serves less.
func TestABadfilterChangesWhatTheBuildServes(t *testing.T) {
	rows := make([]string, 0, 110)
	for range 9 {
		rows = append(rows, "/"+heavyRule+"/")
	}
	for i := range 100 {
		rows = append(rows, "/"+ordinaryRule(i)+"/")
	}
	_, without := gateAndBuildCharges(t, dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "F", Group: "DNSBL_F",
		LogFlag: "1", Rows: rows}}})
	_, with := gateAndBuildCharges(t, dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "F", Group: "DNSBL_F",
		LogFlag: "1", Rows: append(rows, fmt.Sprintf("/%s/$badfilter", heavyRule))}}})
	if with >= without {
		t.Errorf("the build serves %d bytes with the $badfilter, %d without; want less with it", with, without)
	}
}
