package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A dcc that downloaded nothing new (no geoip.update marker) still converts when the country lists are missing: the
// conversion is the only writer of the ISO list and Top Spammers, so skipping it would leave the box without them.
func TestADccWithoutANewDownloadConvertsWhenTheCountryListsAreMissing(t *testing.T) {
	t.Parallel()
	x := extrasBox(t)
	if err := os.Remove(filepath.Join(x.CCDir, ".geoip_isos")); err != nil {
		t.Fatal(err)
	}
	converted := false
	x.Convert = func(context.Context) bool { converted = true; return true }
	stand(&x, nil)
	out := x.Stage(context.Background(), nil)
	if !converted || !out.GeoIPChanged {
		t.Errorf("converted = %v, GeoIPChanged = %v; want both: the missing country lists are converted", converted, out.GeoIPChanged)
	}
}
