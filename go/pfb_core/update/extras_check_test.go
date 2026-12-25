package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Scenario Outline: Blacklist archives fetched because their data is missing are a check when they are all there are (issue #5886)
//
//	Given the selected providers ut1 and olbat, and an Update that extra:bl is not due in
//	When it downloads the archives of those whose folder is missing
//	Then extra:bl is checked only when both were downloaded
func TestMissingBlacklistArchivesAreACheckWhenAllAreDownloaded(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		missing []string
		fail    []string
		want    []string
	}{
		"both missing":                  {[]string{"ut1", "olbat"}, nil, []string{"extra:bl"}},
		"one missing":                   {[]string{"olbat"}, nil, nil},
		"both missing, one that failed": {[]string{"ut1", "olbat"}, []string{"blacklist/olbat"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			x := extrasBox(t)
			for _, id := range tc.missing {
				if err := os.RemoveAll(filepath.Join(x.DBDir, id)); err != nil {
					t.Fatal(err)
				}
			}
			got := downloads(&x, tc.fail...)
			out := x.Stage(t.Context(), nil)
			if len(*got) != len(tc.missing) || !slices.Equal(out.Succeeded, tc.want) || len(out.Attempted) != 0 {
				t.Errorf("expected %d downloads and %q succeeded, actual %q and %+v", len(tc.missing), tc.want, *got, out)
			}
		})
	}
}
