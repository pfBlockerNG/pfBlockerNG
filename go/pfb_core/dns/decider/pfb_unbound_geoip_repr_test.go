package decider

import (
	"path/filepath"
	"testing"
)

// The quoted value in the failure row writes each byte that is not UTF-8 as Python's repr writes a surrogateescape
// byte, \udcXX, so the row keeps the byte; the value after "IP:" writes it as \DDD.
func TestAFailedGeoIPLookupQuotesABadByteAsItsSurrogateEscape(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("testdata", "GeoLite2-Country-Test.mmdb"))
	settings := m.snapshot.Load().settings
	drainPyError()

	m.geoIPCode(settings, "2001:4860:4860::8888%\xff\xfe\xc3")
	const want = `[pfBlockerNG]: MaxMind Reader failed: '2001:4860:4860::8888%\udcff\udcfe\udcc3' does not appear to be an IPv4 or IPv6 address.: IP: 2001:4860:4860::8888%\255\254\195` + "\n"
	if got := drainPyError(); got != want {
		t.Fatalf("py_error.log = %q, want %q", got, want)
	}
}
