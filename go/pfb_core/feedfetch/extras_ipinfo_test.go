package feedfetch_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Scenario: the country data comes from IPinfo Lite (issue #291)
//
// GIVEN an earlier database of IPinfo Lite, and one of MaxMind
// WHEN a new one is downloaded THEN it is in the share under its own name, marked as new and as not converted, and MaxMind's stays: the lists
// in service were made from it
// WHEN what arrives is an archive or no database THEN the row is refused, and the earlier database stays.
func TestTheCountryDatabaseOfIPinfoIsPublishedAsItIsServed(t *testing.T) {
	const database = "new\x00\xab\xcd\xefMaxMind.com"
	for _, tc := range []struct{ name, body, want, reason string }{
		{"a database", database, database, ""},
		{"an error page", "<html><body>Unknown token</body></html>\n", "old", "not_a_maxmind_db"},
		{"an archive", string(gzipOf(t, []byte(database))), "old", "archive_not_publishable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, _ := extrasPort(t, []byte(tc.body), time.Time{})
			share, db := t.TempDir(), t.TempDir()
			for name, text := range map[string]string{"ipinfo_lite.mmdb": "old", "GeoLite2-Country.mmdb": "maxmind"} {
				if err := os.WriteFile(filepath.Join(share, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res := extrasFetcher().DownloadExtras(t.Context(), feedfetch.ExtrasConfig{DBDir: db, ASNToken: "tok"}, []feedfetch.Extra{{Kind: "geoip",
				URL: "http://ipinfo.io:" + port + "/ipinfo_lite.mmdb?token=", Dir: share, Download: "ipinfo_lite.mmdb", File: "ipinfo_lite.mmdb"}})
			got, _ := os.ReadFile(filepath.Join(share, "ipinfo_lite.mmdb"))
			if string(got) != tc.want || res.Rows[0].Reason != tc.reason || res.OK != (tc.reason == "") || res.MaxMindError == res.OK {
				t.Errorf("(ok, reason, database) = (%v, %q, %q), want (%q, %q)", res.OK, res.Rows[0].Reason, got, tc.reason, tc.want)
			}
			if got, _ := os.ReadFile(filepath.Join(share, "GeoLite2-Country.mmdb")); string(got) != "maxmind" {
				t.Errorf("MaxMind's database is %q, want it kept", got)
			}
			for _, marker := range []string{filepath.Join(share, feedfetch.GeoIPUnconverted), filepath.Join(db, "geoip.update")} {
				if _, err := os.Stat(marker); (err == nil) != res.OK {
					t.Errorf("%s: %v, want it only with a new database", filepath.Base(marker), err)
				}
			}
			left, _ := os.ReadDir(share)
			for _, e := range left {
				if strings.HasSuffix(e.Name(), ".raw") {
					t.Errorf("%s was left behind", e.Name())
				}
			}
		})
	}
}

// Scenario: the token goes to IPinfo in the address, and MaxMind's key does not go there.
func TestTheCountryDatabaseIsAskedForWithTheToken(t *testing.T) {
	var asked, authorization string
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked, authorization = r.URL.RawQuery, r.Header.Get("Authorization")
		w.WriteHeader(http.StatusForbidden)
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	row := feedfetch.Extra{Kind: "geoip", URL: "http://ipinfo.io:" + u.Port() + "/ipinfo_lite.mmdb?token=", Dir: t.TempDir(), Download: "ipinfo_lite.mmdb",
		File: "ipinfo_lite.mmdb"}
	cfg := feedfetch.ExtrasConfig{DBDir: t.TempDir(), ASNToken: "to/k", MaxMindAccount: "account", MaxMindKey: "maxmind-key"}
	res := extrasFetcher().DownloadExtras(t.Context(), cfg, []feedfetch.Extra{row})
	if asked != "token=to%2Fk" || authorization != "" || res.OK {
		t.Errorf("IPinfo was asked with %q and authorization %q (ok %v), want the token alone", asked, authorization, res.OK)
	}
}

// Scenario: when the lists were made from the other source, the former one's files go, and nothing else.
func TestTheFilesOfTheFormerCountrySourceAreRemoved(t *testing.T) {
	const generation = "..GeoLite2-Country.tar.gz.1.0000abcd"
	for _, tc := range []struct {
		provider string
		gone     []string
	}{
		{"ipinfo", []string{generation, "..GeoLite2-Country.tar.gz.lock", ".GeoLite2-Country.tar.gz", "GeoLite2-Country.tar.gz", "GeoLite2-Country.tar.gz.orig", "COPYRIGHT.txt", "GeoLite2-Country-Blocks-IPv4.csv",
			"GeoLite2-Country-Locations-en.csv", "GeoLite2-Country.mmdb", "LICENSE.txt", "ip2location_lite.mmdb", "ip2location_lite.mmdb.raw"}},
		{"ip2location", []string{generation, "..GeoLite2-Country.tar.gz.lock", ".GeoLite2-Country.tar.gz", "GeoLite2-Country.tar.gz", "GeoLite2-Country.tar.gz.orig", "COPYRIGHT.txt", "GeoLite2-Country-Blocks-IPv4.csv",
			"GeoLite2-Country-Locations-en.csv", "GeoLite2-Country.mmdb", "LICENSE.txt", "ipinfo_lite.mmdb", "ipinfo_lite.mmdb.raw"}},
		{"maxmind", []string{"ipinfo_lite.mmdb", "ipinfo_lite.mmdb.raw", "ip2location_lite.mmdb", "ip2location_lite.mmdb.raw"}},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			share := t.TempDir()
			for _, dir := range []string{generation, "cc"} {
				if err := os.Mkdir(filepath.Join(share, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{generation + "/GeoLite2-Country.mmdb", "..GeoLite2-Country.tar.gz.lock", "GeoLite2-Country.tar.gz", "GeoLite2-Country.tar.gz.orig", "GeoLite2-Country-Blocks-IPv4.csv",
				"GeoLite2-Country-Locations-en.csv", "ipinfo_lite.mmdb", "ipinfo_lite.mmdb.raw", "ip2location_lite.mmdb", "ip2location_lite.mmdb.raw", "asn.mmdb", "cc/US_v4.txt", "NOTES.txt"} {
				if err := os.WriteFile(filepath.Join(share, name), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for name, to := range map[string]string{".GeoLite2-Country.tar.gz": generation, "GeoLite2-Country.mmdb": ".GeoLite2-Country.tar.gz/GeoLite2-Country.mmdb",
				"LICENSE.txt": ".GeoLite2-Country.tar.gz/LICENSE.txt", "COPYRIGHT.txt": ".GeoLite2-Country.tar.gz/COPYRIGHT.txt"} {
				if err := os.Symlink(to, filepath.Join(share, name)); err != nil {
					t.Fatal(err)
				}
			}
			before := names(t, share)
			feedfetch.ExtrasSettings{CountryProvider: tc.provider}.RemoveFormerCountrySource(share)
			want := slices.DeleteFunc(before, func(name string) bool { return slices.Contains(tc.gone, name) })
			if got := names(t, share); !slices.Equal(got, want) {
				t.Errorf("the share has %q, want %q", got, want)
			}
		})
	}
}

func names(t *testing.T, dir string) (list []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		list = append(list, e.Name())
	}
	return list
}

// Scenario Outline: IPinfo is the source of the country data and of the ASN data (issue #6251)
//
// GIVEN the two rows, which have one address, and an earlier database of each
// WHEN they are downloaded
// THEN IPinfo is asked once: a new file is in service as both databases, a refused one as neither, and the ASN data of before stays when the
// ASN table cannot be made of the new file.
func TestOneDownloadOfIPinfoLiteServesBothSources(t *testing.T) {
	const database = "new\x00\xab\xcd\xefMaxMind.com"
	for _, tc := range []struct {
		name, body         string
		table              bool
		country, asn       string
		countryWhy, asnWhy string
	}{
		{"a database", database, true, database, database, "", ""},
		{"no ASN table", database, false, database, "old", "", "publication_failed"},
		{"an error page", "<html><body>Unknown token</body></html>\n", true, "old", "old", "not_a_maxmind_db", "not_a_maxmind_db"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := 0
			srvURL, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
				asked++
				w.Write([]byte(tc.body))
			})
			u, err := url.Parse(srvURL)
			if err != nil {
				t.Fatal(err)
			}
			share := t.TempDir()
			country, asn := filepath.Join(share, "ipinfo_lite.mmdb"), filepath.Join(share, "asn.mmdb")
			// what a run that was cut off left is no obstacle
			for _, path := range []string{country, asn, asn + ".raw"} {
				if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			row := feedfetch.Extra{Kind: "geoip", URL: "http://ipinfo.io:" + u.Port() + "/ipinfo_lite.mmdb?token=", Dir: share, Download: "ipinfo_lite.mmdb",
				File: "ipinfo_lite.mmdb"}
			second := row
			second.Kind, second.Download, second.File = "asn", "asn.mmdb", "asn.mmdb"
			cfg := feedfetch.ExtrasConfig{DBDir: t.TempDir(), ASNToken: "tok", ASNTable: func(context.Context, string) bool { return tc.table }}
			res := extrasFetcher().DownloadExtras(t.Context(), cfg, []feedfetch.Extra{row, second})
			if asked != 1 {
				t.Errorf("IPinfo was asked %d times, want once", asked)
			}
			if len(res.Rows) != 2 || res.Rows[0].Reason != tc.countryWhy || res.Rows[1].Reason != tc.asnWhy || res.OK != (tc.asnWhy == "") ||
				res.Rows[1].Kind != "asn" || res.Rows[1].Download != "asn.mmdb" {
				t.Errorf("the rows are %+v (ok %v), want the reasons %q and %q", res.Rows, res.OK, tc.countryWhy, tc.asnWhy)
			}
			for path, want := range map[string]string{country: tc.country, asn: tc.asn} {
				if got, _ := os.ReadFile(path); string(got) != want {
					t.Errorf("%s is %q, want %q", filepath.Base(path), got, want)
				}
			}
			one, _ := os.Stat(country)
			two, _ := os.Stat(asn)
			if res.OK && !os.SameFile(one, two) {
				t.Error("the two databases are two files, want one file with two names")
			}
			if got := names(t, share); slices.Contains(got, "asn.mmdb.raw") || slices.Contains(got, "ipinfo_lite.mmdb.raw") {
				t.Errorf("the share has %q, want no part of a download", got)
			}
		})
	}
}

// Scenario: a run is cut off while it gives the country database its second name (issue #6251)
//
// GIVEN that name, asn.mmdb.raw, left behind
// WHEN the ASN data alone is downloaded next, and what arrives is refused
// THEN the country database is as it was: nothing was written through the other name.
func TestADownloadOfASNDataDoesNotWriteToTheCountryDatabase(t *testing.T) {
	port, _ := extrasPort(t, []byte("<html><body>Unknown token</body></html>\n"), time.Time{})
	share := t.TempDir()
	country := filepath.Join(share, "ipinfo_lite.mmdb")
	if err := os.WriteFile(country, []byte("in service"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(country, filepath.Join(share, "asn.mmdb.raw")); err != nil {
		t.Fatal(err)
	}
	res := extrasFetcher().DownloadExtras(t.Context(), feedfetch.ExtrasConfig{DBDir: t.TempDir(), ASNToken: "tok"}, []feedfetch.Extra{{Kind: "asn",
		URL: "http://ipinfo.io:" + port + "/ipinfo_lite.mmdb?token=", Dir: share, Download: "asn.mmdb", File: "asn.mmdb"}})
	if got, _ := os.ReadFile(country); res.OK || string(got) != "in service" {
		t.Errorf("the country database is %q after a refused ASN download (ok %v), want it untouched", got, res.OK)
	}
}
