package decider

import (
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// A long value is cut at a character boundary: a 2-byte character across the cut is left out whole, so the failure row
// stays valid UTF-8 and one row.
func TestAFailedGeoIPLookupCutsALongValueBeforeACharacterItWouldSplit(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("testdata", "GeoLite2-Country-Test.mmdb"))
	settings := m.snapshot.Load().settings
	drainPyError()

	head := "2001:4860:4860::8888%" + strings.Repeat("a", geoIPShownMax-1-len("2001:4860:4860::8888%"))
	value := head + "é" + strings.Repeat("b", 16) // é is bytes 63 and 64: the cut at 64 would split it
	if got := m.geoIPCode(settings, value); got != "unk" {
		t.Errorf("geoIPCode(%q) = %q, want unk", value, got)
	}
	got := drainPyError()
	if n := strings.Count(got, "\n"); n != 1 || !strings.Contains(got, "MaxMind Reader failed") {
		t.Fatalf("py_error.log = %q, want one failure row", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("the failure row %q is not valid UTF-8: the cut split a character", got)
	}
	if !strings.Contains(got, "IP: "+head+"...(") {
		t.Fatalf("the failure row %q does not show the value up to the character the cut would split", got)
	}
}
