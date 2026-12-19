package decider

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// The failure row names the value twice. A long value is cut to its first bytes and its length, so the row stays
// short whatever the answer holds.
func TestAFailedGeoIPLookupOfALongValueIsAShortRow(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("testdata", "GeoLite2-Country-Test.mmdb"))
	settings := m.snapshot.Load().settings
	drainPyError()

	value := "2001:4860:4860::8888%" + strings.Repeat("a", 70000)
	if got := m.geoIPCode(settings, value); got != "unk" {
		t.Errorf("geoIPCode(<%d bytes>) = %q, want unk", len(value), got)
	}
	got := drainPyError()
	if n := strings.Count(got, "MaxMind Reader failed"); n != 1 {
		t.Fatalf("py_error.log has %d failure rows, want 1", n)
	}
	if len(got) > 512 {
		t.Fatalf("the failure row is %d bytes, want at most 512", len(got))
	}
	if marker := fmt.Sprintf("(%d bytes)", len(value)); strings.Count(got, marker) != 2 {
		t.Fatalf("the failure row %q does not give the value's length %q at both of its places", got, marker)
	}
	if !strings.Contains(got, "IP: 2001:4860:4860::8888%aaaa") {
		t.Fatalf("the failure row %q does not start the value with its first bytes", got)
	}
}
