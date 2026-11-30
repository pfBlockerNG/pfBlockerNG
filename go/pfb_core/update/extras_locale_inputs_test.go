package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A locale change converts the country lists again only from the CSVs the conversion reads. Without them (the Locations file
// of the new locale, or a Blocks file, gone from the share) the conversion fails, and trying it again would fail every Update
// at full cost: the lists wait for the next MaxMind download, which brings the CSVs back.
func TestALocaleChangeWithoutItsCSVsIsNotConvertedAgain(t *testing.T) {
	t.Parallel()
	for _, missing := range []string{"GeoLite2-Country-Locations-fr.csv", "GeoLite2-Country-Blocks-IPv4.csv", "GeoLite2-Country-Blocks-IPv6.csv"} {
		t.Run(missing, func(t *testing.T) {
			x := extrasBox(t)
			x.Locale = "fr"
			if err := os.WriteFile(filepath.Join(x.CCDir, ".geoip_locale"), []byte("en\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"GeoLite2-Country-Locations-fr.csv", "GeoLite2-Country-Blocks-IPv4.csv", "GeoLite2-Country-Blocks-IPv6.csv"} {
				if name != missing {
					touchFile(t, filepath.Join(x.GeoIPShare, name))
				}
			}
			os.Remove(filepath.Join(x.GeoIPShare, missing))
			converted := false
			x.Convert = func(context.Context) bool { converted = true; return false }
			stand(&x, nil)
			x.Stage(context.Background(), nil)
			if converted {
				t.Errorf("the lists were converted again without %s, want no attempt", missing)
			}
		})
	}
}

// A conversion under a locale other than English reads the continent names from the English Locations file too (#4125):
// without it no MaxMind country is placed and the conversion fails, so a change to that locale waits for the download.
func TestALocaleChangeWithoutTheEnglishLocationsIsNotConvertedAgain(t *testing.T) {
	t.Parallel()
	x := extrasBox(t)
	x.Locale = "fr"
	if err := os.WriteFile(filepath.Join(x.CCDir, ".geoip_locale"), []byte("en\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GeoLite2-Country-Locations-fr.csv", "GeoLite2-Country-Blocks-IPv4.csv", "GeoLite2-Country-Blocks-IPv6.csv"} {
		touchFile(t, filepath.Join(x.GeoIPShare, name))
	}
	os.Remove(filepath.Join(x.GeoIPShare, "GeoLite2-Country-Locations-en.csv"))
	converted := false
	x.Convert = func(context.Context) bool { converted = true; return false }
	stand(&x, nil)
	x.Stage(context.Background(), nil)
	if converted {
		t.Error("the lists were converted again without GeoLite2-Country-Locations-en.csv, want no attempt")
	}
}
