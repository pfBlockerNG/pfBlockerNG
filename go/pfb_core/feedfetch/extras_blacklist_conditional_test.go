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

// categoryArchive is a gzipped tar of members, each a name and its bytes.
func categoryArchive(t *testing.T, members ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for i := 0; i < len(members); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: members[i], Mode: 0o644, Size: int64(len(members[i+1]))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(members[i+1]))
	}
	tw.Close()
	zw.Close()
	return b.Bytes()
}

// Feature: a check for a new category archive downloads it only when it changed (issue #6101)
//
// GIVEN a provider whose server says "not modified" to the validator of its last answer, an ETag or a Last-Modified time
// WHEN the archive is checked again THEN nothing is downloaded, the check succeeds, and no category is marked for parsing
// AND a changed archive is published, a forced download and one without the categories ask without a validator,
// AND so does a check of another source, AND an archive that was refused is asked for again: the validator stays that of the categories in use.
func TestACategoryArchiveIsDownloadedOnlyWhenItChanged(t *testing.T) {
	const dayOne, dayTwo, dayThree = "Mon, 21 Dec 2026 10:00:00 GMT", "Tue, 22 Dec 2026 10:00:00 GMT", "Wed, 23 Dec 2026 10:00:00 GMT"
	for name, h := range map[string]struct{ answer, ask, one, two, three string }{
		"an ETag":              {"ETag", "If-None-Match", `"v1"`, `"v2"`, `"v3"`},
		"a Last-Modified time": {"Last-Modified", "If-Modified-Since", dayOne, dayTwo, dayThree},
	} {
		t.Run(name, func(t *testing.T) {
			body, version, status, sent, asked := categoryArchive(t, "bl/adult/domains", "one.example\n"), h.one, http.StatusOK, 0, ""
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
			dir, path := t.TempDir(), "/ut1.tar.gz"
			live := filepath.Join(dir, "ut1")
			check := func(when string, force, ok bool, wantAsked string, downloads int, published bool, want string) {
				t.Helper()
				os.Remove(filepath.Join(live, "ut1.update")) // the Update that parsed the last download took it
				sent, asked = 0, ""
				res := extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir, Force: force},
					[]feedfetch.Extra{{Kind: "blacklist", URL: "http://ut1.example:" + u.Port() + path, Dir: dir, Download: "ut1.tar.gz", File: "ut1.tar.gz", Provider: "ut1"}})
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
			body, version = categoryArchive(t, "bl/adult/domains", "two.example\n"), h.two
			check("a changed archive", false, true, h.one, 1, true, "two.example\n")
			status = http.StatusInternalServerError
			check("a forced download that fails", true, false, "", 1, false, "two.example\n")
			check("the check after it", false, true, h.two, 0, false, "two.example\n")
			status = http.StatusOK
			body, version = categoryArchive(t, "bl/readme", "no category\n"), h.three
			check("an archive without a category", false, false, h.two, 1, false, "two.example\n")
			body = categoryArchive(t, "bl/adult/domains", "three.example\n")
			check("the archive repaired", false, true, h.two, 1, true, "three.example\n")
			if err := os.RemoveAll(live); err != nil {
				t.Fatal(err)
			}
			check("no categories left", false, true, "", 1, true, "three.example\n")
			for _, file := range []string{"ut1_adult", "ut1.update"} {
				os.Remove(filepath.Join(live, file))
			}
			check("an empty folder", false, true, "", 1, true, "three.example\n")
			path = "/moved/ut1.tar.gz"
			check("another source", false, true, "", 1, true, "three.example\n")
			check("the same source again", false, true, h.three, 0, false, "three.example\n")
		})
	}
}

// GIVEN a server that sent an ETag WHEN its next archive has a Last-Modified time only THEN the check after it asks with that time: the ETag
// was the older archive's.
func TestACategoryArchiveIsAskedForWithItsOwnValidator(t *testing.T) {
	const day = "Tue, 22 Dec 2026 10:00:00 GMT"
	answers, asked := []string{"ETag", `"v1"`}, ""
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("If-None-Match") + "|" + r.Header.Get("If-Modified-Since")
		w.Header().Set(answers[0], answers[1])
		w.Write(categoryArchive(t, "bl/adult/domains", "one.example\n"))
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, want := range []string{"|", `"v1"|`, "|" + day} {
		res := extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir}, []feedfetch.Extra{{Kind: "blacklist",
			URL: "http://ut1.example:" + u.Port() + "/ut1.tar.gz", Dir: dir, Download: "ut1.tar.gz", File: "ut1.tar.gz", Provider: "ut1"}})
		if !res.OK || asked != want {
			t.Errorf("(ok, validators) = (%v, %q), want (true, %q)", res.OK, asked, want)
		}
		answers = []string{"Last-Modified", day}
	}
}

// GIVEN an archive whose marker, which has its categories parsed, cannot be written WHEN it is published THEN the check fails, so the next one
// downloads it again instead of taking a "not modified" for lists that were never parsed. A folder of the marker's name stands in for a full disk.
func TestACategoryArchiveWithoutItsMarkerIsRefused(t *testing.T) {
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		w.Write(categoryArchive(t, "bl/adult/domains", "one.example\n", "ut1.update/domains", "x.example\n"))
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	res := extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir}, []feedfetch.Extra{{Kind: "blacklist",
		URL: "http://ut1.example:" + u.Port() + "/ut1.tar.gz", Dir: dir, Download: "ut1.tar.gz", File: "ut1.tar.gz", Provider: "ut1"}})
	_, published := os.Stat(filepath.Join(dir, "ut1", "ut1_adult"))
	_, stored := os.Stat(filepath.Join(dir, "ut1.tar.gz.orig.etag"))
	if res.OK || published == nil || stored == nil {
		t.Errorf("(ok, published, validator stored) = (%v, %v, %v), want none", res.OK, published == nil, stored == nil)
	}
}

// GIVEN categories of a new source whose record could not be written WHEN the old source is checked again THEN it is asked without a validator:
// the one stored is not its own.
func TestACategoryArchiveWithoutARecordOfItsSourceIsAskedForInFull(t *testing.T) {
	asked := ""
	srvURL, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get("If-None-Match")
		w.Header().Set("ETag", `"v1"`)
		w.Write(categoryArchive(t, "bl/adult/domains", "one.example\n"))
	})
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, path := range []string{"/old/ut1.tar.gz", "/new/ut1.tar.gz", "/old/ut1.tar.gz"} {
		res := extrasFetcher().DownloadExtras(context.Background(), feedfetch.ExtrasConfig{DBDir: dir}, []feedfetch.Extra{{Kind: "blacklist",
			URL: "http://ut1.example:" + u.Port() + path, Dir: dir, Download: "ut1.tar.gz", File: "ut1.tar.gz", Provider: "ut1"}})
		if !res.OK || asked != "" {
			t.Errorf("%s: (ok, validator) = (%v, %q), want (true, none)", path, res.OK, asked)
		}
		if err := os.MkdirAll(filepath.Join(dir, "ut1.tar.gz.source.part"), 0o755); err != nil { // the record cannot be written from here on
			t.Fatal(err)
		}
	}
}
