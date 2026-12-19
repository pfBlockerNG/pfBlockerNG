package decider

import (
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// A value that is not valid UTF-8 is written with each invalid byte as its \DDD, so the failure row is valid UTF-8 and
// one row, short value or long.
func TestAFailedGeoIPLookupOfAValueThatIsNotUTF8IsAValidRow(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("testdata", "GeoLite2-Country-Test.mmdb"))
	settings := m.snapshot.Load().settings
	drainPyError()

	const value = "2001:4860:4860::8888%\xff\xfe\xc3"
	if got := m.geoIPCode(settings, value); got != "unk" {
		t.Errorf("geoIPCode(%q) = %q, want unk", value, got)
	}
	got := drainPyError()
	if n := strings.Count(got, "\n"); n != 1 || !strings.Contains(got, "MaxMind Reader failed") {
		t.Fatalf("py_error.log = %q, want one failure row", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("the failure row %q is not valid UTF-8", got)
	}
	if want := `IP: 2001:4860:4860::8888%\255\254\195` + "\n"; !strings.HasSuffix(got, want) {
		t.Fatalf("the failure row %q does not end %q", got, want)
	}
}
