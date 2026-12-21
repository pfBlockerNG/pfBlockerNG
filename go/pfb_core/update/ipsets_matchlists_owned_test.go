package update

import (
	"maps"
	"path/filepath"
	"testing"
)

// Scenario Outline: an Update removes only the Match lists it wrote
// GIVEN files in match/generated that no Update of Core wrote, named as its lists are or not: a departed feed's list of an
// earlier version, an administrator's own file, and a list moved there from 4.0
// WHEN the sets are built, with the country database there or missing
// THEN those files stay, beside the lists the Update writes (issue #5158).
func TestAnUpdateRemovesOnlyTheMatchListsItWrote(t *testing.T) {
	t.Parallel()
	others := map[string]string{"pfB_Match_Rep_Old_v4.txt": "192.0.2.0/24\n", "pfB_Match_Rep_notes.txt": "192.0.2.7\n",
		"pfB_Match_Rep_A_v4.txt": "203.0.113.0/24\n!203.0.113.9\n"}
	for _, tc := range []struct {
		name  string
		geo   func(string) string
		wrote map[string]string
	}{
		{"with the database", chinaOrUS, map[string]string{"pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}},
		{"without it", nil, map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, map[string]any{"dMax": true, "countryBlacklistAction": "match"})
			for name, text := range others {
				touch(t, filepath.Join(generatedDir(s), name), text)
			}
			s.Geo = tc.geo
			build(t, s, in)
			want := maps.Clone(others)
			maps.Copy(want, tc.wrote)
			wantGenerated(t, s, "after the first Update", want)
		})
	}
}
