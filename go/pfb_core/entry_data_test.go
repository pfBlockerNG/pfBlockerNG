package main

import (
	"os"
	"path/filepath"
	"testing"
)

// GIVEN Core's country list, ASN table and the files of a category provider THEN an entry of a group is known when they name it, whole; and
// each kind has no data without its files, without its folder, or with a link in their place.
func TestEntryDataNamesWhatCoreHas(t *testing.T) {
	cc, db := t.TempDir(), t.TempDir()
	table := filepath.Join(db, "asn.txt")
	writeFile(t, filepath.Join(cc, ".geoip_isos"), "DE [ Germany ],DE_rep [ Germany ],North_America [Continent]")
	writeFile(t, table, "AS13 [ Headquarters ]\nAS133 [ AS7 Labs ]\n")
	if err := os.Mkdir(filepath.Join(db, "ut1"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(db, "ut1", "ut1_mixed_adult"), "a.example\n")
	check := entryData(cc, table, db)
	for _, tc := range []struct {
		kind, ref     string
		named, loaded bool
	}{
		{"country", "DE", true, true}, {"country", "DE_rep", true, true}, {"country", "North_America", true, true}, {"country", "D", false, true}, {"country", "NL", false, true},
		{"asn", "AS13", true, true}, {"asn", "AS133", true, true}, {"asn", "AS1", false, true}, {"asn", "AS7", false, true},
		{"category", "ut1/mixed-adult", true, true}, {"category", "ut1/games", false, true}, {"category", "other/games", false, false},
	} {
		if named, loaded := check(tc.kind, tc.ref); named != tc.named || loaded != tc.loaded {
			t.Errorf("%s %s = %t, %t; want %t, %t", tc.kind, tc.ref, named, loaded, tc.named, tc.loaded)
		}
	}
	empty := t.TempDir()
	if err := os.Symlink(table, filepath.Join(empty, "link")); err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func(kind, ref string) (bool, bool){"no paths": entryData("", "", ""), "empty folders": entryData(empty, filepath.Join(empty, "link"), empty)} {
		for kind, ref := range map[string]string{"country": "DE", "asn": "AS13", "category": "ut1/mixed-adult"} {
			if named, loaded := check(kind, ref); named || loaded {
				t.Errorf("%s: %s = %t, %t; want no data", name, kind, named, loaded)
			}
		}
	}
}
