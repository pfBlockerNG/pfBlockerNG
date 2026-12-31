package feedfetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
)

// writeMember refuses a member name that would leave the staging directory, whatever checked the names before it
// (pfb_archive_unsafe_member is the first line; this is the last).
func TestWriteMemberRefusesANameThatLeavesTheDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "staged")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &Fetcher{}
	for _, name := range []string{"../escape", "a/../../escape", "/abs/escape"} {
		if err := f.writeMember(dir, name, false, true, strings.NewReader("x")); err == nil {
			t.Errorf("writeMember(%q) = nil, want a refusal", name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "escape")); err == nil {
		t.Errorf("a member was written outside the staging directory")
	}
	if err := f.writeMember(dir, "ok/file", false, true, strings.NewReader("x")); err != nil {
		t.Errorf("writeMember(ok/file) = %v, want nil", err)
	}
}

// A TOP1M publication whose new list cannot be renamed into place leaves the old list on disk: it is never moved aside, so
// there is nothing to put back (#3978 review, #4198).
func TestATop1MListThatCannotBeRenamedInLeavesTheOldListOnDisk(t *testing.T) {
	dir := t.TempDir()
	target, base := filepath.Join(dir, "top-1m.csv"), filepath.Join(dir, "top-1m.csv.zip")
	stage, raw := filepath.Join(dir, "stage"), filepath.Join(dir, "top-1m.csv.zip.raw")
	for path, content := range map[string]string{target: "old\n", stage: "new\n", raw: "raw"} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	real := rename
	rename = func(from, to string) error {
		if to == target {
			return os.ErrPermission // neither the new list nor the old one reaches the target
		}
		return real(from, to)
	}
	t.Cleanup(func() { rename = real })
	if top1mCommit(stage, target, base, raw) {
		t.Fatal("the commit succeeded, want a failure")
	}
	var kept []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, _ := os.ReadFile(p); string(b) == "old\n" {
				kept = append(kept, p)
			}
		}
		return nil
	})
	if len(kept) == 0 {
		t.Error("no file holds the old list after the failed commit")
	}
}

// A TOP1M publication that succeeds leaves the list and its baseline, and nothing it set aside on the way.
func TestATop1MCommitLeavesNoResidue(t *testing.T) {
	dir := t.TempDir()
	target, base := filepath.Join(dir, "top-1m.csv"), filepath.Join(dir, "top-1m.csv.zip")
	stage, raw := filepath.Join(dir, "stage"), filepath.Join(dir, "raw")
	for path, content := range map[string]string{target: "old\n", stage: "new\n", raw: "raw", base + ".orig": "old raw"} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !top1mCommit(stage, target, base, raw) {
		t.Fatal("the commit failed")
	}
	os.Remove(raw) // the caller's
	var names []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"top-1m.csv", "top-1m.csv.zip.orig", "top-1m.csv.zip.xxhash128"}
	if !slices.Equal(names, want) {
		t.Errorf("the directory holds %v, want %v", names, want)
	}
}

// After a 304 that reads changed, the list comes from a second, full download: the validators stored with it are that
// download's, not the 304's (#4066 review).
func TestATop1MFullDownloadAfterA304StoresItsOwnValidators(t *testing.T) {
	body := zipOf(t, "top-1m.csv", "1,google.com\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v2"`)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	dir := t.TempDir()
	url := "http://tranco-list.eu:" + port + "/top-1m.csv.zip"
	base := filepath.Join(dir, "top-1m.csv.zip")
	sum := digest.Bytes(body)
	for path, content := range map[string]string{ // a trusted baseline, but the published list is gone: reads changed
		base + ".orig": string(body), base + ".xxhash128": sum, base + ".orig.etag": `"v1"`,
		base + ".source": top1mIdentity("tranco", url, nil),
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f := &Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.11")}, nil
	}
	res := f.DownloadExtras(context.Background(), ExtrasConfig{DBDir: dir, Detect: true},
		[]Extra{{Kind: "top1m", URL: url, Dir: dir, Download: "top-1m.csv.zip", File: "top-1m.csv", Provider: "tranco"}})
	etag, _ := os.ReadFile(base + ".orig.etag")
	if !res.OK || !res.Top1MChanged || string(etag) != `"v2"` {
		t.Errorf("(ok, changed, stored ETag) = (%v, %v, %s), want (true, true, \"v2\")", res.OK, res.Top1MChanged, etag)
	}
}

func zipOf(t *testing.T, name, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.Create(name)
	if err == nil {
		_, err = w.Write([]byte(content))
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A hard link whose target cannot be a file (its path runs through a file) is skipped like any target that was not
// extracted, not a refusal of the whole archive.
func TestAHardLinkThroughAFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ut1_adult"), []byte("adult.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := linkMember(dir, "ut1_adult/sub", "ut1_x"); err != nil {
		t.Fatalf("linkMember through a file = %v, want the link skipped", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "ut1_x")); !os.IsNotExist(err) {
		t.Errorf("ut1_x exists (%v), want nothing published", err)
	}
}

// A member whose name resolves to the extraction folder itself ("t/." once its top folder is stripped) writes nothing,
// and the folder stays a folder.
func TestAMemberNamingTheExtractionFolderWritesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "staged")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &Fetcher{}
	for _, isReg := range []bool{false, true} {
		if err := f.writeMember(dir, ".", false, isReg, strings.NewReader("x")); err != nil {
			t.Errorf("writeMember(.) regular=%v = %v, want nothing written", isReg, err)
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			t.Fatalf("the extraction folder is gone or no longer a folder (%v, %v)", info, err)
		}
	}
}

// redact hides every form a known secret travels in, and leaves reason codes and the URLs a row was given alone: a short
// secret is no reason to rewrite them, and a key typed into a URL is no known secret (#5492).
func TestRedactHidesSecretsAndKeepsReasonCodes(t *testing.T) {
	cfg := ExtrasConfig{MaxMindAccount: "123456", MaxMindKey: "maxmind-key", ASNToken: "asn token+1"}
	row := Extra{Username: "user", Password: "p w+d~x"}
	short := Extra{Password: "a"}
	for _, tc := range []struct {
		in   string
		x    Extra
		gone []string
		want string
	}{
		{in: "staging_space_low", x: short, want: "staging_space_low"},
		{in: `Get "HTTP://lists.example/bl.tar.gz?key=v": refused`, x: row, want: `Get "HTTP://lists.example/bl.tar.gz?key=v": refused`},
		{in: "fetch ftp://bl:Sup3rSecret@h/x?key=v failed", x: row, want: "fetch ftp://bl:Sup3rSecret@h/x?key=v failed"},
		{in: "sent p%20w+d~x and p+w%2Bd~x and p%20w%2Bd~x", x: row, gone: []string{"p%20w+d~x", "p+w%2Bd~x", "p%20w%2Bd~x"}},
		{in: "auth " + base64.StdEncoding.EncodeToString([]byte("user:p w+d~x")), x: row, gone: []string{"dXNlcjpw"}},
		{in: "auth " + base64.StdEncoding.EncodeToString([]byte("123456:maxmind-key")), x: row, gone: []string{"MTIzNDU2"}},
		{in: "token asn+token%2B1 and asn%20token%2B1", x: row, gone: []string{"asn+token%2B1", "asn%20token%2B1"}},
	} {
		got := cfg.redact(tc.in, tc.x)
		if tc.want != "" && got != tc.want {
			t.Errorf("redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, g := range tc.gone {
			if strings.Contains(got, g) {
				t.Errorf("redact(%q) = %q still holds %q", tc.in, got, g)
			}
		}
	}
}

// The same cause gets the same refusal wherever an extraction meets it, with the file it was found in.
func TestExtractRefusedNamesItsFile(t *testing.T) {
	for _, tc := range []struct {
		err                   error
		stage, reason, detail string
	}{
		{errNotADatabase, "structural", "not_a_maxmind_db", "x.raw"},
		{errTop1MArchive, "extract", errTop1MArchive.Error(), "x.raw"},
		{errUnsafeMember, "member", "unsafe_member_name", "x.raw"},
	} {
		r := extractRefused(mimeZip, tc.err, "x.raw")
		if r.Stage != tc.stage || r.Reason != tc.reason || r.Detected != tc.detail {
			t.Errorf("extractRefused(%v) = (%q, %q, %q), want (%q, %q, %q)", tc.err, r.Stage, r.Reason, r.Detected,
				tc.stage, tc.reason, tc.detail)
		}
	}
}

// Each Extra words an extraction failure as the former PHP pfb_download() did for it: its own name, the tool that ran, and the
// ceiling's status 153.
func TestAnExtrasExtractionFailureIsWordedAsPHPWordsIt(t *testing.T) {
	failed := errors.New("unexpected EOF")
	for _, tc := range []struct {
		what string
		err  error
		want string
	}{
		{"top1m gzip", failed, "top1m extraction failed (gunzip exit 1)"},
		{"top1m tar", failed, "top1m extraction failed (tar exit 1)"},
		{"top1m zip", failed, "top1m zip extraction failed (tar exit 1)"},
		{"geoip", failed, "geoip extraction failed (tar exit 1)"},
		{"geoip", errCeiling, "geoip extraction failed (tar exit 153) -- output exceeded the extraction size ceiling"},
		{"blacklist", failed, "blacklist extraction failed (tar exit 1)"},
		{"blacklist", errNoCategory, "blacklist extraction failed (tar exit 0)"},
		{mimeTar, failed, "tar extraction failed (tar exit 1)"},
	} {
		if r := extractRefused(tc.what, tc.err, ""); r.Stage != "extract" || r.Reason != tc.want {
			t.Errorf("extractRefused(%q, %v) = (%q, %q), want (extract, %q)", tc.what, tc.err, r.Stage, r.Reason, tc.want)
		}
	}
}

// A longer secret is hidden whole even when a shorter one is part of it.
func TestRedactHidesALongerSecretWhole(t *testing.T) {
	cfg := ExtrasConfig{MaxMindKey: "abcdef", ASNToken: "abcdefSECRETTAIL"}
	if got := cfg.redact("sent abcdefSECRETTAIL", Extra{}); strings.Contains(got, "SECRETTAIL") {
		t.Errorf("redact = %q still holds SECRETTAIL", got)
	}
}

// The ipinfo token Core puts in the URL of an asn row and of a country row is hidden there whatever its length: the URL a failure names is the
// row's own, the token [redacted] (#5492).
func TestRedactNamesARowsURLOfIPinfoWithoutItsToken(t *testing.T) {
	country := ExtrasSettings{CountryProvider: "ipinfo"}.countryRow()
	for _, row := range []Extra{{Kind: "asn", URL: "https://ipinfo.io/data/ipinfo_lite.mmdb?token="}, country} {
		for token, sent := range map[string]string{"ab1": "ab1", "a b+1": "a%20b%2B1", "LongToken1234": "LongToken1234"} {
			in := `Get "` + row.URL + sent + `": dial tcp: refused`
			got := ExtrasConfig{ASNToken: token}.redact(in, row)
			if want := `Get "` + row.URL + `[redacted]": dial tcp: refused`; got != want {
				t.Errorf("%s, token %q: redact(%q) = %q, want %q", row.Kind, token, in, got, want)
			}
		}
	}
}

// A Blacklist archive that cannot be kept beside its folder is a publication failure, named without a path.
func TestABlacklistArchiveThatCannotBeKeptIsAPublicationFailure(t *testing.T) {
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "bl/adult/domains", Mode: 0o644, Size: 14})
	tw.Write([]byte("adult.example\n"))
	tw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(tb.Bytes()) }))
	t.Cleanup(srv.Close)
	origRename := rename
	rename = func(from, to string) error {
		if strings.HasSuffix(from, ".raw") {
			return os.ErrPermission
		}
		return origRename(from, to)
	}
	t.Cleanup(func() { rename = origRename })
	f := &Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.9")}, nil
	}
	db := t.TempDir()
	feedURL := "http://bl.example:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + "/ut1.tar"
	res := f.DownloadExtras(context.Background(), ExtrasConfig{DBDir: db},
		[]Extra{{Kind: "blacklist", URL: feedURL, Dir: db, Download: "ut1.tar", File: "ut1.tar", Name: "UT1"}})
	if r := res.Rows[0]; res.OK || r.Stage != "publish" || r.Reason != "publication_failed" || strings.Contains(r.Reason, db) {
		t.Errorf("(ok, stage, reason) = (%v, %q, %q), want (false, publish, publication_failed)", res.OK, r.Stage, r.Reason)
	}
}

// A password sent without a user is hidden in the Basic authorization it makes.
func TestRedactHidesAUserlessAuthorization(t *testing.T) {
	in := "auth " + base64.StdEncoding.EncodeToString([]byte(":hunter22"))
	if got := (ExtrasConfig{}).redact(in, Extra{Password: "hunter22"}); strings.Contains(got, "Omh1bnRlcjIy") {
		t.Errorf("redact(%q) = %q still holds the authorization", in, got)
	}
}

// A short password's Basic authorization is long enough to hide without touching reason codes.
func TestRedactHidesAShortPasswordsAuthorization(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("user:pw12"))
	if got := (ExtrasConfig{}).redact("auth "+auth+" staging_space_low", Extra{Username: "user", Password: "pw12"}); strings.Contains(got, auth) ||
		!strings.Contains(got, "staging_space_low") {
		t.Errorf("redact = %q, want the authorization hidden and the reason code kept", got)
	}
}

// errFrom is a context whose Err turns to Canceled from its failFrom-th call on (0: never).
type errFrom struct {
	context.Context
	calls, failFrom int
}

func (c *errFrom) Err() error {
	c.calls++
	if c.failFrom > 0 && c.calls >= c.failFrom {
		return context.Canceled
	}
	return nil
}

// A GeoIP row refused just as the run's context ends is one decision: an aborted row is no MaxMind failure.
func TestAnAbortedGeoIPRowIsNoMaxMindFailure(t *testing.T) {
	run := func(ctx context.Context) ExtrasResult {
		return (&Fetcher{RetryDelay: 1}).DownloadExtras(ctx, ExtrasConfig{DBDir: t.TempDir()},
			[]Extra{{Kind: "geoip", URL: "http://", Dir: t.TempDir(), Download: "GeoLite2-Country.tar.gz",
				File: "GeoLite2-Country.mmdb"}})
	}
	count := &errFrom{Context: context.Background()}
	if res := run(count); res.OK || !res.MaxMindError || res.Rows[0].Stage != "fetch" {
		t.Fatalf("a live run's refusal = %+v, want a MaxMind failure at fetch", res)
	}
	res := run(&errFrom{Context: context.Background(), failFrom: count.calls})
	if res.Rows[0].Stage == "aborted" && res.MaxMindError {
		t.Errorf("an aborted row also reads as a MaxMind failure: %+v", res)
	}
}

// servedOnce serves body at a public name that resolves to this host, and returns the URL of path on it.
func servedOnce(t *testing.T, host, path string, body []byte) (*Fetcher, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) }))
	t.Cleanup(srv.Close)
	f := &Fetcher{RetryDelay: 1}
	f.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.9")}, nil
	}
	return f, "http://" + host + ":" + srv.URL[strings.LastIndex(srv.URL, ":")+1:] + path
}

// countryDownload downloads body as MaxMind's country database into share.
func countryDownload(t *testing.T, share string, body []byte) ExtrasResult {
	t.Helper()
	f, url := servedOnce(t, "maxmind.example", "/country.tar.gz", body)
	return f.DownloadExtras(context.Background(), ExtrasConfig{DBDir: t.TempDir()},
		[]Extra{{Kind: "geoip", URL: url, Dir: share, Download: "GeoLite2-Country.tar.gz", File: "GeoLite2-Country.mmdb"}})
}

// Issue #5899: an Update killed while it publishes a new country database leaves the marker, beside it, that has the next daily run convert it.
func TestANewCountryDatabaseIsMarkedBeforeItIsPublished(t *testing.T) {
	share := t.TempDir()
	if err := os.WriteFile(filepath.Join(share, GeoIPUnconverted), []byte("fr"), 0o644); err != nil { // the previous database has no French names
		t.Fatal(err)
	}
	renames := 0
	origRename := rename
	rename = func(from, to string) error {
		renames++
		if failed, err := os.ReadFile(filepath.Join(share, GeoIPUnconverted)); err != nil || len(failed) != 0 {
			t.Errorf("the marker when %s is published = %q, %v; want an empty one, as no language of this database failed", filepath.Base(to), failed, err)
		}
		return origRename(from, to)
	}
	t.Cleanup(func() { rename = origRename })
	if res := countryDownload(t, share, geoipTarGz(t, maxMindMembersShipped...)); !res.OK || renames == 0 {
		t.Fatalf("the download = %+v with %d renames, want it published", res, renames)
	}
}

// Issue #5899: an archive that is refused publishes nothing, so it leaves nothing to convert.
func TestARefusedCountryArchiveMarksNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		extra []zipMember
		live  string // a folder of the share at a member's name
	}{"a member MaxMind does not ship": {extra: []zipMember{{"asn.csv", []byte("x\n")}}}, "a member that may not replace its live entry": {live: "LICENSE.txt"}} {
		t.Run(name, func(t *testing.T) {
			share := t.TempDir()
			if err := os.MkdirAll(filepath.Join(share, tc.live), 0o755); err != nil {
				t.Fatal(err)
			}
			if res := publishGeoIPArchive(t, share, append(slices.Clone(maxMindMembersShipped), tc.extra...)...); res.OK {
				t.Fatal("the archive was published")
			}
			if _, err := os.Stat(filepath.Join(share, GeoIPUnconverted)); !os.IsNotExist(err) {
				t.Errorf("the marker is there (%v)", err)
			}
		})
	}
}

// Issue #291: earlier versions kept the same data as CSV files.
//
// Scenario Outline: GIVEN a share with the files of MaxMind's CSV archive, as Core published them or as pfBlockerNG 4.0 did
// WHEN a new country database is published THEN they are gone, and all else in the share stays
// WHEN the download is refused THEN they stay.
func TestTheCountryCSVsOfEarlierVersionsAreRemoved(t *testing.T) {
	const csv, notice = "GeoLite2-Country-Blocks-IPv4.csv", "LICENSE.txt"
	for name, tc := range map[string]struct {
		core    bool
		refused []byte // a download that is refused
	}{"published by Core": {core: true}, "published by 4.0": {}, "a refused download": {core: true, refused: []byte("no database")},
		"a refused archive": {core: true, refused: geoipTarGz(t, zipMember{"LICENSE.txt", []byte("l\n")})}} {
		t.Run(name, func(t *testing.T) {
			share := t.TempDir()
			kept := map[string]string{"asn.mmdb": "asn", "GeoLite2-City.mmdb": "city", "cc/US_v4.txt": "192.0.2.0/24\n", "other.csv": "x",
				// names like the old ones that no version made
				"GeoLite2-Country-mine.csv": "x", "GeoLite2-Country-Locations-mine.csv": "x", "..GeoLite2-Country-CSV.zip.mine/a": "x"}
			if err := writeEntries(kept)(share); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{csv: "network\n", "GeoLite2-Country-Blocks-IPv6.csv": "network\n",
				"GeoLite2-Country-Locations-pt-BR.csv": "pt\n", notice: "old\n"}
			if !tc.core {
				for _, name := range []string{"GeoLite2-Country-CSV.zip", "GeoLite2-Country-CSV.zip.orig", "GeoLite2-Country-CSV.zip.raw"} {
					files[name] = "zip"
				}
				if err := writeEntries(files)(share); err != nil {
					t.Fatal(err)
				}
			} else if !mergeIntoDir(share, "GeoLite2-Country-CSV.zip", writeEntries(files)) {
				t.Fatal("the CSVs were not published")
			} else {
				for _, name := range []string{".GeoLite2-Country-CSV.zip.entry", "..GeoLite2-Country-CSV.zip.1.0a1b2c3d.link"} { // killed publications'
					if err := os.Symlink("x", filepath.Join(share, name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			refused, body := tc.refused != nil, tc.refused
			if !refused {
				body = geoipTarGz(t, maxMindMembersShipped...)
			}
			if res := countryDownload(t, share, body); res.OK == refused {
				t.Fatalf("the download = %+v", res)
			}
			entries, err := os.ReadDir(share)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if old := strings.Contains(e.Name(), "GeoLite2-Country-") && !strings.Contains(e.Name(), "mine"); old && !refused {
					t.Errorf("%s is still there", e.Name())
				}
			}
			for name, text := range kept {
				assertEntry(t, share, name, text)
			}
			if refused {
				assertEntry(t, share, csv, "network\n")
			} else {
				assertEntry(t, share, notice, "l\n")
			}
		})
	}
}
