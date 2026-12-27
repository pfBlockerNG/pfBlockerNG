package feedfetch_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Feature: a check for a new category archive downloads it only when it changed (issue #6101)
//
// GIVEN a provider whose server says "not modified" to the validator of its last answer, an ETag or a Last-Modified time
// WHEN the archive is checked again THEN nothing is downloaded, the check succeeds, and no category is marked for parsing
// AND a changed archive is published, a forced download and one without the categories ask without a validator,
// AND an archive that was refused is asked for again: the validator stays that of the categories in use.
func TestACategoryArchiveIsDownloadedOnlyWhenItChanged(t *testing.T) {
	archive := func(member, domain string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		tw := tar.NewWriter(zw)
		if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0o644, Size: int64(len(domain))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(domain))
		tw.Close()
		zw.Close()
		return b.Bytes()
	}
	const dayOne, dayTwo, dayThree = "Mon, 21 Dec 2026 10:00:00 GMT", "Tue, 22 Dec 2026 10:00:00 GMT", "Wed, 23 Dec 2026 10:00:00 GMT"
	for name, h := range map[string]struct{ answer, ask, one, two, three string }{
		"an ETag":              {"ETag", "If-None-Match", `"v1"`, `"v2"`, `"v3"`},
		"a Last-Modified time": {"Last-Modified", "If-Modified-Since", dayOne, dayTwo, dayThree},
	} {
		t.Run(name, func(t *testing.T) {
			body, version, status, sent, asked := archive("bl/adult/domains", "one.example\n"), h.one, http.StatusOK, 0, ""
			srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
				if asked = r.Header.Get(h.ask); asked != "" && asked == version {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				sent++
				w.Header().Set(h.answer, version)
				w.WriteHeader(status)
				w.Write(body)
			})
			u, err := url.Parse(srvURL)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			live := filepath.Join(dir, "ut1")
			check := func(when string, force, ok bool, wantAsked string, downloads int, published bool, want string) {
				t.Helper()
				os.Remove(filepath.Join(live, "ut1.update")) // the Update that parsed the last download took it
				sent, asked = 0, ""
				res := extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir, Force: force},
					[]feedfetch.Extra{{Kind: "blacklist", URL: "http://ut1.example:" + u.Port() + "/ut1.tar.gz", Dir: dir, Download: "ut1.tar.gz", File: "ut1.tar.gz", Provider: "ut1"}})
				got, _ := os.ReadFile(filepath.Join(live, "ut1_adult"))
				_, err := os.Stat(filepath.Join(live, "ut1.update"))
				if res.OK != ok || asked != wantAsked || sent != downloads || (err == nil) != published || string(got) != want {
					t.Errorf("%s: (ok, validator, downloads, to parse, list) = (%v, %q, %d, %v, %q), want (%v, %q, %d, %v, %q)\n%+v", when,
						res.OK, asked, sent, err == nil, got, ok, wantAsked, downloads, published, want, res.Rows)
				}
			}
			check("the first download", false, true, "", 1, true, "one.example\n")
			check("an unchanged archive", false, true, h.one, 0, false, "one.example\n")
			check("a forced download", true, true, "", 1, true, "one.example\n")
			body, version = archive("bl/adult/domains", "two.example\n"), h.two
			check("a changed archive", false, true, h.one, 1, true, "two.example\n")
			status = http.StatusInternalServerError
			check("a forced download that fails", true, false, "", 1, false, "two.example\n")
			check("the check after it", false, true, h.two, 0, false, "two.example\n")
			status = http.StatusOK
			body, version = archive("bl/readme", "no category\n"), h.three
			check("an archive without a category", false, false, h.two, 1, false, "two.example\n")
			body = archive("bl/adult/domains", "three.example\n")
			check("the archive repaired", false, true, h.two, 1, true, "three.example\n")
			if err := os.RemoveAll(live); err != nil {
				t.Fatal(err)
			}
			check("no categories left", false, true, "", 1, true, "three.example\n")
		})
	}
}
