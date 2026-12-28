package feedfetch_test

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// zipped is an archive with the members, each a name and its text.
func zipped(t *testing.T, members ...string) string {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < len(members); i += 2 {
		m, err := w.Create(members[i])
		if err != nil {
			t.Fatal(err)
		}
		m.Write([]byte(members[i+1]))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Scenario: IP2Location LITE serves its databases in a zip archive, beside a license and a readme (issue #291)
//
// GIVEN an earlier database
// WHEN a new archive is downloaded THEN its database takes the place of the earlier one, with the time of the server, and nothing else of the
// archive is in the share
// WHEN IP2Location refuses the token, which it answers with status 200 and a text THEN the row is refused as with a 401
// WHEN it answers anything else THEN the row is refused, a text that says why is in the log, and the earlier database stays.
func TestTheDatabasesOfIP2LocationArePublishedFromTheirArchive(t *testing.T) {
	const database = "new\x00\xab\xcd\xefMaxMind.com"
	served := time.Date(2026, 12, 14, 23, 53, 14, 0, time.UTC)
	for _, tc := range []struct{ name, body, reason, detected string }{
		{"an archive", zipped(t, "LICENSE-CC-BY-SA-4.0.TXT", "license", "README_LITE.TXT", "readme", "IP2LOCATION-LITE-DB1.MMDB", database), "", ""},
		{"a refused token", "NO PERMISSION", "401 Unauthorized", "NO PERMISSION"},
		{"another answer", "THIS FILE CAN ONLY BE DOWNLOADED 5 TIMES PER HOUR\n", "not_a_maxmind_db", "THIS FILE CAN ONLY BE DOWNLOADED 5 TIMES PER HOUR"},
		{"an archive without a database", zipped(t, "README_LITE.TXT", "readme"), "no_database", "a.mmdb.raw"},
		{"an archive whose database is none", zipped(t, "IP2LOCATION-LITE-DB1.MMDB", "text"), "not_a_maxmind_db", "a.mmdb.raw"},
		{"a damaged archive", zipped(t, "IP2LOCATION-LITE-DB1.MMDB", database)[:60], "probe_failed", "a.mmdb.raw"},
		{"the database itself", database, "probe_failed", "a.mmdb.raw"},
	} {
		for _, kind := range []string{"geoip", "asn"} {
			t.Run(kind+" "+tc.name, func(t *testing.T) {
				port, _ := extrasPort(t, []byte(tc.body), served)
				share, db := t.TempDir(), t.TempDir()
				file := filepath.Join(share, "a.mmdb")
				if err := os.WriteFile(file, []byte("old"), 0o644); err != nil {
					t.Fatal(err)
				}
				res := extrasFetcher().DownloadExtras(t.Context(), feedfetch.ExtrasConfig{DBDir: db, IP2LocationToken: "tok"}, []feedfetch.Extra{{Kind: kind,
					URL: "http://ip2location.com:" + port + "/download/?file=X&token=", Dir: share, Download: "a.mmdb", File: "a.mmdb", IP2Location: true}})
				row, want := res.Rows[0], "old"
				if tc.reason == "" {
					want = database
				}
				if got, _ := os.ReadFile(file); string(got) != want || row.Reason != tc.reason || row.Detected != tc.detected || res.OK != (tc.reason == "") {
					t.Errorf("(ok, reason, detected, database) = (%v, %q, %q, %q), want (%q, %q, %q)", res.OK, row.Reason, row.Detected, got, tc.reason, tc.detected, want)
				}
				if tc.name == "a refused token" && row.Status != http.StatusUnauthorized {
					t.Errorf("the status is %d, want 401", row.Status)
				}
				info, err := os.Stat(file)
				if err != nil {
					t.Fatal(err)
				}
				if res.OK && !info.ModTime().Equal(served) {
					t.Errorf("the database is of %v, want %v", info.ModTime(), served)
				}
				if _, err := os.Stat(filepath.Join(db, kind+".update")); res.OK && err != nil {
					t.Errorf("a new database left no marker: %v", err)
				}
				for _, name := range names(t, share) {
					if name != "a.mmdb" && name != feedfetch.GeoIPUnconverted {
						t.Errorf("%s was left in the share", name)
					}
				}
			})
		}
	}
}

// Scenario: IP2Location is asked with its own token, and no other provider's goes there, nor its token elsewhere.
func TestIP2LocationIsAskedWithItsOwnToken(t *testing.T) {
	asked := map[string]string{}
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path] = r.URL.RawQuery + r.Header.Get("Authorization")
		w.WriteHeader(http.StatusForbidden)
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := feedfetch.ExtrasConfig{DBDir: t.TempDir(), ASNToken: "ipinfo", IP2LocationToken: "to/k", MaxMindAccount: "account", MaxMindKey: "maxmind-key"}
	var rows []feedfetch.Extra
	for _, kind := range []string{"geoip", "asn"} {
		rows = append(rows, feedfetch.Extra{Kind: kind, URL: "http://ip2location.com:" + u.Port() + "/" + kind + "?file=X&token=", Dir: t.TempDir(), Download: "a.mmdb", File: "a.mmdb", IP2Location: true},
			feedfetch.Extra{Kind: kind, URL: "http://ipinfo.io:" + u.Port() + "/ipinfo-" + kind + "?token=", Dir: t.TempDir(), Download: "a.mmdb", File: "a.mmdb"})
	}
	extrasFetcher().DownloadExtras(t.Context(), cfg, rows)
	for path, want := range map[string]string{"/geoip": "file=X&token=to%2Fk", "/asn": "file=X&token=to%2Fk", "/ipinfo-geoip": "token=ipinfo", "/ipinfo-asn": "token=ipinfo"} {
		if asked[path] != want {
			t.Errorf("%s was asked with %q, want %q", path, asked[path], want)
		}
	}
}

// Scenario Outline: the token is in no refusal, wherever the answer repeats it: in its middle, across the end of what is kept of it, and, for one so
// short that it shows as plain text (redact), in the address.
func TestTheTokenOfIP2LocationIsHidden(t *testing.T) {
	for _, tc := range []struct{ name, token, answer, want string }{
		{"in the middle", "ip2l-secret/1", "bad request token=ip2l-secret/1 or token=ip2l-secret%2F1\n", "bad request token=[redacted] or token=[redacted]"},
		{"across the end", "ip2l-secret/1", strings.Repeat("x", 250) + "ip2l-secret/1", strings.Repeat("x", 250) + "[redac"},
		{"a short one", "abc", "no file at http://ip2location.com:{port}/download/?file=X&token=abc", "no file at http://ip2location.com:{port}/download/?file=X&token=[redacted]"},
	} {
		var port string
		srvURL, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(strings.ReplaceAll(tc.answer, "{port}", port)))
		})
		u, err := url.Parse(srvURL)
		if err != nil {
			t.Fatal(err)
		}
		port = u.Port()
		res := extrasFetcher().DownloadExtras(t.Context(), feedfetch.ExtrasConfig{DBDir: t.TempDir(), IP2LocationToken: tc.token}, []feedfetch.Extra{{Kind: "geoip",
			URL: "http://ip2location.com:" + port + "/download/?file=X&token=", Dir: t.TempDir(), Download: "a.mmdb", File: "a.mmdb", IP2Location: true}})
		if got, want := res.Rows[0].Detected, strings.ReplaceAll(tc.want, "{port}", port); got != want {
			t.Errorf("%s: the refusal says %q, want %q", tc.name, got, want)
		}
	}
}

// Scenario Outline: an archive that the firewall has no room for (#2658)
// GIVEN an earlier database
// WHEN the archive, or the database in it, is larger than what is allowed THEN the row is refused, and the earlier database stays.
func TestAnArchiveOfIP2LocationWithoutRoomKeepsTheDatabase(t *testing.T) {
	const database = "new\x00\xab\xcd\xefMaxMind.com"
	body := zipped(t, "IP2LOCATION-LITE-DB1.MMDB", database)
	for _, tc := range []struct {
		name          string
		free, ceiling int
		stage, reason string
	}{
		{"room for both", len(body), len(database), "", ""},
		{"no space for the archive", len(body) - 1, len(database), "size", "staging_space_low"},
		{"a database past the ceiling", len(body), len(database) - 1, "extract", "zip publish failed (tar exit 153) -- output exceeded the extraction size ceiling"},
	} {
		port, _ := extrasPort(t, []byte(body), time.Time{})
		share := t.TempDir()
		file := filepath.Join(share, "a.mmdb")
		if err := os.WriteFile(file, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		f := extrasFetcher()
		f.FreeBytes = func(string) (uint64, bool) { return uint64(tc.free), true }
		f.SetExtractMax(int64(tc.ceiling))
		res := f.DownloadExtras(t.Context(), feedfetch.ExtrasConfig{DBDir: t.TempDir(), IP2LocationToken: "tok"}, []feedfetch.Extra{{Kind: "asn",
			URL: "http://ip2location.com:" + port + "/download/?file=X&token=", Dir: share, Download: "a.mmdb", File: "a.mmdb", IP2Location: true}})
		want := "old"
		if tc.reason == "" {
			want = database
		}
		if got, _ := os.ReadFile(file); string(got) != want || res.Rows[0].Stage != tc.stage || res.Rows[0].Reason != tc.reason {
			t.Errorf("%s: (stage, reason, database) = (%q, %q, %q), want (%q, %q, %q)", tc.name, res.Rows[0].Stage, res.Rows[0].Reason, got, tc.stage, tc.reason, want)
		}
	}
}
