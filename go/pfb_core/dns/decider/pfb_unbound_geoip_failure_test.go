package decider

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reply column the GeoIP lookup reads comes from the answer, so its text is the zone's. A lookup that fails writes one
// py_error.log row whatever that text holds (a line break in it is escaped as \010, as the reply row escapes control
// characters), and at most one such row per SILENCE_LOG_INTERVAL of the module's clock: each distinct answer would
// otherwise add a row.

func TestAFailedGeoIPLookupOfAValueWithALineBreakIsOneEscapedRow(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("testdata", "GeoLite2-Country-Test.mmdb"))
	settings := m.snapshot.Load().settings
	drainPyError()

	const value = "2001:4860:4860::8888%a\nb"
	if got := m.geoIPCode(settings, value); got != "unk" {
		t.Errorf("geoIPCode(%q) = %q, want unk", value, got)
	}
	want := `[pfBlockerNG]: MaxMind Reader failed: '2001:4860:4860::8888%a\nb' does not appear to be an IPv4 or IPv6 address.: IP: 2001:4860:4860::8888%a\010b` + "\n"
	if got := drainPyError(); got != want {
		t.Errorf("py_error.log rows = %q, want the one row %q", got, want)
	}
}

func TestFailedGeoIPLookupsAreLoggedOncePerInterval(t *testing.T) {
	m, _ := geoModule(t, "true", filepath.Join("testdata", "GeoLite2-Country-Test.mmdb"))
	settings := m.snapshot.Load().settings
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	m.clock = func() time.Time { return now }
	drainPyError()
	rows := 0
	lookup := func(scope string) {
		t.Helper()
		if got := m.geoIPCode(settings, "2001:4860:4860::8888%"+scope); got != "unk" {
			t.Fatalf("geoIPCode with scope %q = %q, want unk", scope, got)
		}
		rows += strings.Count(drainPyError(), "MaxMind Reader failed")
	}
	lookup("one")
	lookup("two")
	now = now.Add(SILENCE_LOG_INTERVAL - time.Millisecond)
	lookup("three")
	if rows != 1 {
		t.Fatalf("three distinct failed lookups inside one interval wrote %d rows, want 1", rows)
	}
	now = now.Add(time.Millisecond)
	lookup("four")
	if rows != 2 {
		t.Fatalf("a failed lookup once the interval has passed brought the rows to %d, want 2", rows)
	}
}
