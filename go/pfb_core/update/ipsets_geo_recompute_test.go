package update

import (
	"testing"
)

// When an Update recomputes for the country database (issue #5159): only when the lists rest on a country, and only once.

// Scenario Outline: the country database comes and goes with no feed and no setting changed
// GIVEN the lists of outageFixture
// WHEN Updates run with the country database there or missing, in turn
// THEN an Update recomputes the lists the first time, as there is no state yet, and once more when the database is back after
// lists were built without it, but not when Reputation is off.
func TestTheCountryDatabaseRecomputesOnlyWhatRestsOnIt(t *testing.T) {
	t.Parallel()
	us := everywhere("US")
	for _, tc := range []struct {
		name   string
		policy map[string]any
		geo    []func(string) string
		ran    []bool
	}{
		{"dMax, built without it", dMaxOf5, []func(string) string{nil, nil, us, us}, []bool{true, false, true, false}},
		{"dMax, built with it", dMaxOf5, []func(string) string{us, nil, nil, us}, []bool{true, false, false, false}},
		{"Reputation off", map[string]any{}, []func(string) string{nil, nil, us, us}, []bool{true, false, false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := outageFixture(t, tc.policy)
			for i, geo := range tc.geo {
				s.Geo = geo
				if ran := build(t, s, in).Closing != nil; ran != tc.ran[i] {
					t.Errorf("Update %d with the database there: %t: recomputed %t, want %t", i+1, geo != nil, ran, tc.ran[i])
				}
			}
		})
	}
}
