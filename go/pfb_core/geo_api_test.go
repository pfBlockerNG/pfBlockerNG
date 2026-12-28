package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// geoRig is a logRig whose ASN table sits beside its folders.
func newGeoRig(t *testing.T) *logRig {
	t.Helper()
	r := newLogRig(t)
	r.methods = map[string]method{}
	(&logFiles{logDir: r.logDir, dbDir: r.dbDir, ccDir: r.ccDir, asnTable: filepath.Join(r.dbDir, "asn.txt"), geoipDir: r.dbDir}).wrap(r.methods)
	return r
}

func searchASN(t *testing.T, r *logRig, term string) []string {
	t.Helper()
	got, err := r.call(t, "SearchASN", fmt.Sprintf(`{"term": %q}`, term))
	if err != nil {
		t.Fatalf("SearchASN %q: %v", term, err)
	}
	var reply struct{ ASNs []string }
	asJSON(t, got, &reply)
	return reply.ASNs
}

func TestSearchASNAnswersTheTableLinesThatHoldTheTermWhateverItsCase(t *testing.T) {
	r := newGeoRig(t)
	r.write(t, filepath.Join(r.dbDir, "asn.txt"), "AS13335 [ CLOUDFLARENET ]\nAS15169 [ Google LLC ]\nAS396982 [ GOOGLE-CLOUD-PLATFORM ]\n")

	if got, want := searchASN(t, r, "goo"), []string{"AS15169 [ Google LLC ]", "AS396982 [ GOOGLE-CLOUD-PLATFORM ]"}; !slices.Equal(got, want) {
		t.Errorf("goo: got %q, want %q", got, want)
	}
	if got := searchASN(t, r, "AS1333"); !slices.Equal(got, []string{"AS13335 [ CLOUDFLARENET ]"}) {
		t.Errorf("AS1333: got %q", got)
	}
	if got := searchASN(t, r, "nothing"); got == nil || len(got) != 0 {
		t.Errorf("no match: got %#v, want an empty list", got)
	}
}

// PHP's mb_stripos, which the page searched with before, folds case: a final sigma matches a capital one.
func TestSearchASNFoldsCaseAsThePageDid(t *testing.T) {
	r := newGeoRig(t)
	r.write(t, filepath.Join(r.dbDir, "asn.txt"), "AS64500 [ τέλος ]\n")

	if got := searchASN(t, r, "ΤΈΛΟΣ"); !slices.Equal(got, []string{"AS64500 [ τέλος ]"}) {
		t.Errorf("ΤΈΛΟΣ: got %q, want the τέλος line", got)
	}
}

// A search folds case fully, as a reader types: someone looking for Straße may type STRASSE.
func TestSearchASNFindsSharpSWhenTypedAsSS(t *testing.T) {
	r := newGeoRig(t)
	r.write(t, filepath.Join(r.dbDir, "asn.txt"), "AS64501 [ Straße ]\n")

	for _, term := range []string{"STRASSE", "strasse", "STRAßE"} {
		if got := searchASN(t, r, term); !slices.Equal(got, []string{"AS64501 [ Straße ]"}) {
			t.Errorf("%s: got %q, want the Straße line", term, got)
		}
	}
}

// The query folds as the rows do: a lowercase final sigma finds a capital row, and an ß finds a row spelled with SS.
func TestSearchASNFoldsTheQueryAsTheRows(t *testing.T) {
	r := newGeoRig(t)
	r.write(t, filepath.Join(r.dbDir, "asn.txt"), "AS64502 [ ΤΈΛΟΣ ]\nAS64503 [ STRASSE ]\n")

	if got := searchASN(t, r, "τέλος"); !slices.Equal(got, []string{"AS64502 [ ΤΈΛΟΣ ]"}) {
		t.Errorf("τέλος: got %q, want the ΤΈΛΟΣ line", got)
	}
	if got := searchASN(t, r, "straße"); !slices.Equal(got, []string{"AS64503 [ STRASSE ]"}) {
		t.Errorf("straße: got %q, want the STRASSE line", got)
	}
}

func TestSearchASNAnswersAtMostTwentyLines(t *testing.T) {
	r := newGeoRig(t)
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&b, "AS%d [ Example ]\n", i)
	}
	r.write(t, filepath.Join(r.dbDir, "asn.txt"), b.String())

	got := searchASN(t, r, "example")
	if len(got) != 20 || got[0] != "AS1 [ Example ]" || got[19] != "AS20 [ Example ]" {
		t.Errorf("got %d lines %q, want the first 20", len(got), got)
	}
}

func TestSearchASNWithoutATableAnswersNothing(t *testing.T) {
	r := newGeoRig(t)
	if got := searchASN(t, r, "google"); got == nil || len(got) != 0 {
		t.Errorf("got %#v, want an empty list", got)
	}
}

func TestSearchASNRefusesAMissingTermAndALinkedTable(t *testing.T) {
	r := newGeoRig(t)
	if _, err := r.call(t, "SearchASN", `{}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("no term: got %v, want invalid_argument", err)
	}
	secret := r.write(t, filepath.Join(r.logDir, "secret"), "AS1 [ secret ]\n")
	if err := os.Symlink(secret, filepath.Join(r.dbDir, "asn.txt")); err != nil {
		t.Fatal(err)
	}
	if got, err := r.call(t, "SearchASN", `{"term": "secret"}`); err == nil {
		t.Errorf("a linked table answered %v", got)
	}
}

func TestGetGeoISOsAnswersTheCountryFoldersISOList(t *testing.T) {
	r := newGeoRig(t)
	isos := func() string {
		t.Helper()
		got, err := r.call(t, "GetGeoISOs", `{}`)
		if err != nil {
			t.Fatalf("GetGeoISOs: %v", err)
		}
		var reply struct{ ISOs *string }
		asJSON(t, got, &reply)
		if reply.ISOs == nil {
			t.Fatalf("GetGeoISOs answered %v, with no isos", got)
		}
		return *reply.ISOs
	}

	if got := isos(); got != "" {
		t.Errorf("no list yet: got %q, want none", got)
	}
	r.write(t, filepath.Join(r.ccDir, ".geoip_isos"), "DE [ Germany ],DE_rep [ Germany ],Africa [Continent]\n")
	if got := isos(); got != "DE [ Germany ],DE_rep [ Germany ],Africa [Continent]" {
		t.Errorf("got %q", got)
	}
}

func TestGetGeoISOsRefusesALinkedList(t *testing.T) {
	r := newGeoRig(t)
	secret := r.write(t, filepath.Join(r.logDir, "secret"), "secret")
	if err := os.Symlink(secret, filepath.Join(r.ccDir, ".geoip_isos")); err != nil {
		t.Fatal(err)
	}
	if got, err := r.call(t, "GetGeoISOs", `{}`); err == nil {
		t.Errorf("a linked list answered %v", got)
	}
}

func TestSearchASNReadsPastALineLongerThanAScannersDefault(t *testing.T) {
	r := newGeoRig(t)
	r.write(t, filepath.Join(r.dbDir, "asn.txt"), "AS1 [ "+strings.Repeat("x", 100<<10)+" ]\nAS2 [ Wanted ]\n")
	if got := searchASN(t, r, "wanted"); !slices.Equal(got, []string{"AS2 [ Wanted ]"}) {
		t.Errorf("got %q", got)
	}
}

func TestALinkedTableOrListIsCoresFaultNotTheCallers(t *testing.T) {
	r := newGeoRig(t)
	secret := r.write(t, filepath.Join(r.logDir, "secret"), "AS1 [ secret ]\n")
	for _, link := range []string{filepath.Join(r.dbDir, "asn.txt"), filepath.Join(r.ccDir, ".geoip_isos")} {
		if err := os.Symlink(secret, link); err != nil {
			t.Fatal(err)
		}
	}
	for method, params := range map[string]string{"SearchASN": `{"term": "secret"}`, "GetGeoISOs": `{}`} {
		if _, err := r.call(t, method, params); apiCode(err) != codeInternal {
			t.Errorf("%s: got %v, want internal (the caller names no file)", method, err)
		}
	}
}

func TestGetGeoISOsWithoutACountryFolderReadsNothing(t *testing.T) {
	r := newLogRig(t)
	r.methods = map[string]method{}
	(&logFiles{logDir: r.logDir, dbDir: r.dbDir}).wrap(r.methods)
	t.Chdir(r.logDir)
	r.write(t, filepath.Join(r.logDir, ".geoip_isos"), "DE [ Germany ]")
	got, err := r.call(t, "GetGeoISOs", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct{ ISOs string }
	asJSON(t, got, &reply)
	if reply.ISOs != "" {
		t.Errorf("got %q from the working directory, want none", reply.ISOs)
	}
}

// Scenario (#4724): GeoLookup answers what the GeoIP and the ASN databases hold for an address, and nothing for one they do not hold, or
// without the databases.
func TestGeoLookupAnswersTheCountryAndTheASOfAnAddress(t *testing.T) {
	r := newGeoRig(t)
	lookup := func(address string) string {
		t.Helper()
		got, err := r.call(t, "GeoLookup", fmt.Sprintf(`{"address": %q}`, address))
		if err != nil {
			t.Fatalf("GeoLookup %s: %v", address, err)
		}
		var reply struct{ Country, ASN string }
		asJSON(t, got, &reply)
		return reply.Country + "|" + reply.ASN
	}
	if got := lookup("216.160.83.56"); got != "|" {
		t.Errorf("without the databases: %q", got)
	}
	for path, from := range map[string]string{filepath.Join(r.ccDir, ".country.mmdb"): "dns/decider/testdata/GeoLite2-Country-Test.mmdb",
		filepath.Join(r.dbDir, "asn.mmdb"): "geoip/testdata/asn-test.mmdb"} {
		r.write(t, path, readFile(t, from))
	}
	if got := lookup("216.160.83.56"); got != "US|" {
		t.Errorf("216.160.83.56: %q, want US and no AS", got)
	}
	if got := lookup("192.0.2.7"); got != "|  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |" {
		t.Errorf("192.0.2.7: %q, want its AS", got)
	}
	for _, params := range []string{`{}`, `{"address": "example.com"}`, `{"address": "fe80::1%em0"}`} {
		if _, err := r.call(t, "GeoLookup", params); apiCode(err) != codeInvalidArgument {
			t.Errorf("%s: %v, want it refused", params, err)
		}
	}
	r.write(t, filepath.Join(r.dbDir, "asn.mmdb"), "no database")
	if _, err := r.call(t, "GeoLookup", `{"address": "192.0.2.1"}`); apiCode(err) != codeInternal || strings.Contains(err.Error(), r.dbDir) {
		t.Errorf("a broken database: %v, want an internal error that names no path", err)
	}
}
