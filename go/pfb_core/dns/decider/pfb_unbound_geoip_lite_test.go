package decider

import (
	"path/filepath"
	"testing"
)

// Issue #291: the reply row shows the country's code from IPinfo Lite too, whose country field is a name, and logs no failure.
func TestTheReplyRowReadsTheCountryFromIPinfoLite(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("..", "..", "geoip", "testdata", "ipinfo-lite-test.mmdb"))
	settings := m.snapshot.Load().settings
	for address, want := range map[string]string{"2.125.160.216": "GB", "2001:218::1": "JP", "8.8.8.8": "unk", "10.0.0.1": "prv"} {
		if got, failure := m.geoIPLookup(settings, address); got != want || failure != "" {
			t.Errorf("geoIPLookup(%s) = %q, failure %q; want %q and none", address, got, failure, want)
		}
	}
}
