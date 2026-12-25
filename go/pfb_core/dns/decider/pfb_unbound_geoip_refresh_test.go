package decider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// replaceDatabase puts the testdata database name in place at path, as an Update publishes a new one: by a rename.
func replaceDatabase(t *testing.T, path, name string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".new", b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// #5907: MaxMind requires current data, so the reply rows follow a database that an Update replaced, without a restart: the module looks
// for a new file at most once per SILENCE_LOG_INTERVAL. One that does not open leaves the reader as it was, and a closed module opens none.
func TestReplyRowsFollowANewGeoIPDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "GeoLite2-Country.mmdb")
	replaceDatabase(t, path, "GeoLite2-Country-Test.mmdb")
	m, _ := geoModule(t, "true", path)
	settings := m.snapshot.Load().settings
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	m.clock = func() time.Time { return now }
	code := func(want, when string) {
		t.Helper()
		if got := m.geoIPCode(settings, "6.1.0.1"); got != want { // US in the second database alone
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	code("unk", "with the first database")
	replaceDatabase(t, path, "GeoIP2-Country-Test.mmdb")
	now = now.Add(SILENCE_LOG_INTERVAL - time.Millisecond)
	code("unk", "within the interval")
	now = now.Add(time.Millisecond)
	code("US", "after the interval")

	replaceDatabase(t, path, "README")
	drainPyError()
	now = now.Add(SILENCE_LOG_INTERVAL)
	code("US", "after a file that is no database")
	now = now.Add(SILENCE_LOG_INTERVAL)
	code("US", "an interval later")
	if got := strings.Count(drainPyError(), "Failed to open MaxMind DB"); got != 1 {
		t.Errorf("a file that is no database was reported %d times, want once", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	now = now.Add(SILENCE_LOG_INTERVAL)
	code("US", "without a file")

	replaceDatabase(t, path, "GeoIP2-Country-Test.mmdb")
	m.closeMaxmind()
	now = now.Add(SILENCE_LOG_INTERVAL)
	code("unk", "once closed")
}
