package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A locale change converts the country lists again only from the database. Without it the conversion fails, and trying it again would fail
// every Update at full cost: the lists wait for the next MaxMind download, which brings the database back.
func TestALocaleChangeWithoutTheDatabaseIsNotConvertedAgain(t *testing.T) {
	t.Parallel()
	x := extrasBox(t)
	x.Locale = "fr"
	if err := os.WriteFile(filepath.Join(x.CCDir, ".geoip_locale"), []byte("en\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(x.GeoIPShare, "GeoLite2-Country.mmdb")); err != nil {
		t.Fatal(err)
	}
	converted := false
	x.Convert = func(context.Context) bool { converted = true; return false }
	stand(&x, map[string]int{"dcc": 1}) // the missing database is asked for, and does not arrive
	x.Stage(context.Background(), nil)
	if converted {
		t.Error("the lists were converted again without GeoLite2-Country.mmdb, want no attempt")
	}
}
