package geoip_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// The country's ISO code (#4322), "" for an address the database does not hold or a host that is not an address.
func TestCountryIsTheISOCodeTheDatabaseHolds(t *testing.T) {
	const db = "../dns/decider/testdata/GeoLite2-Country-Test.mmdb"
	for ip, want := range map[string]string{"2.125.160.216": "GB", "2001:218::1": "JP", "10.0.0.1": "", "bogus": ""} {
		if got, err := geoip.Country(db, ip); got != want || err != nil {
			t.Errorf("Country(%q) = %q, %v; want %q, nil", ip, got, err, want)
		}
	}
}

// The logs' ASN blob (#4322) is what the former `pfblockerng.sh iptoasn` printed, byte for byte (its
// mmdblookup pipeline run over asn-test.mmdb), so the syslog asn= value and the three ASN CSV columns stay
// as they were; "" for an address the database does not hold or a host that is not an address.
func TestASNIsTheBlobIptoasnPrinted(t *testing.T) {
	const db = "testdata/asn-test.mmdb"
	for ip, want := range map[string]string{
		"192.0.2.7":    "  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |",
		"2001:db8::1":  "  ASN:  AS64501 | domain:  example.net | name:  Exämple Net |",
		"203.0.113.9":  "  ASN:  AS64502 | domain:  | name:  No Domain |",
		"198.51.100.1": "",
		"bogus":        "",
	} {
		if got, err := geoip.ASN(db, ip); got != want || err != nil {
			t.Errorf("ASN(%q) = %q, %v; want %q, nil", ip, got, err, want)
		}
	}
}

func TestASNLogRecordKeepsProviderTextInItsField(t *testing.T) {
	db := filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.Write(t, db, []any{"en"}, []geoiptest.Network{{
		Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		Record: map[string]any{"asn": "AS64500", "domain": "example.net", "name": "Transit | division: Europe ｜ Group：North"},
	}})
	const want = "  ASN:  AS64500 | domain:  example.net | name:  Transit division Europe Group North |"
	if got, err := geoip.ASN(db, "192.0.2.1"); got != want || err != nil {
		t.Errorf("ASN = %q, %v; want %q, nil", got, err, want)
	}
}

// Issue #291: IPinfo Lite answers as the database it takes the place of: the country's code, not its name, and the ASN blob of asn.mmdb,
// without Lite's country fields, with a domain or a name that Lite leaves out as an empty one, and "" for a network of no AS.
func TestIPinfoLiteAnswersAsTheOtherDatabases(t *testing.T) {
	const db = "testdata/ipinfo-lite-test.mmdb"
	for ip, want := range map[string][2]string{
		"2.125.160.216": {"GB", "  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |"},
		"2.125.161.1":   {"DE", ""},
		"2.125.162.1":   {"FR", "  ASN:  AS64502 | domain:  | name:  No Domain |"},
		"2.125.163.1":   {"IT", "  ASN:  AS64503 | domain:  | name:  |"},
		"2001:218::1":   {"JP", "  ASN:  AS64501 | domain:  example.net | name:  Exämple Net |"},
		"10.0.0.1":      {"", ""},
		"bogus":         {"", ""},
	} {
		if got, err := geoip.Country(db, ip); got != want[0] || err != nil {
			t.Errorf("Country(%q) = %q, %v; want %q, nil", ip, got, err, want[0])
		}
		if got, err := geoip.ASN(db, ip); got != want[1] || err != nil {
			t.Errorf("ASN(%q) = %q, %v; want %q, nil", ip, got, err, want[1])
		}
	}
}

// #6818: the fields are those of the text, as the database has them, of each kind of database; nil for no AS.
func TestASIsTheTextsFields(t *testing.T) {
	ip2location := filepath.Join(t.TempDir(), "ip2location.mmdb")
	geoiptest.Write(t, ip2location, []any{"en"}, []geoiptest.Network{
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Record: map[string]any{"autonomous_system_number": 64500, "autonomous_system_organization": "A | B, \"C\""}},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Record: map[string]any{"autonomous_system_number": 4200000000, "autonomous_system_organization": "-"}},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Record: map[string]any{"autonomous_system_number": 0, "autonomous_system_organization": "-"}}})
	const old, lite = "testdata/asn-test.mmdb", "testdata/ipinfo-lite-test.mmdb"
	for _, tc := range []struct {
		db, ip string
		want   *geoip.AS
	}{
		{old, "192.0.2.7", &geoip.AS{Number: 64500, Name: "Example, Inc.", Domain: "example.com"}},
		{old, "203.0.113.9", &geoip.AS{Number: 64502, Name: "No Domain"}},
		{old, "198.51.100.1", nil},
		{old, "bogus", nil},
		{lite, "2001:218::1", &geoip.AS{Number: 64501, Name: "Exämple   Net", Domain: "example.net"}},
		{lite, "2.125.163.1", &geoip.AS{Number: 64503}},
		{lite, "2.125.161.1", nil},
		{ip2location, "198.51.100.1", &geoip.AS{Number: 64500, Name: `A | B, "C"`}},
		{ip2location, "192.0.2.1", nil},
		{ip2location, "203.0.113.1", &geoip.AS{Number: 4200000000}},
	} {
		d := geoip.Database{Path: tc.db}
		if got, err := d.AS(tc.ip); !reflect.DeepEqual(got, tc.want) || err != nil {
			t.Errorf("AS(%q) of %s = %+v, %v; want %+v, nil", tc.ip, filepath.Base(tc.db), got, err, tc.want)
		}
		d.Close()
	}
	d := geoip.Database{Path: filepath.Join(t.TempDir(), "none.mmdb")}
	if got, err := d.AS("192.0.2.7"); got != nil || err == nil {
		t.Errorf("without the database: %+v, %v; want an error", got, err)
	}
}

// A database can hold any text as a code, and the event logs are CSV files: what is no ISO code is no answer (issue #291).
func TestACodeThatIsNoISOCodeIsNoCountry(t *testing.T) {
	db := filepath.Join(t.TempDir(), "lite.mmdb")
	geoiptest.Write(t, db, []any{"en"}, []geoiptest.Network{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Record: map[string]any{"country_code": "US,x\nforged"}},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Record: map[string]any{"country": map[string]any{"iso_code": "us"}}}})
	for _, ip := range []string{"198.51.100.1", "203.0.113.1"} {
		if got, err := geoip.Country(db, ip); got != "" || err != nil {
			t.Errorf("Country(%q) = %q, %v; want none", ip, got, err)
		}
	}
}

// A database that cannot be read is an error, not an empty answer.
func TestALookupInADatabaseThatCannotBeReadFails(t *testing.T) {
	if _, err := geoip.Country("testdata/absent.mmdb", "192.0.2.7"); err == nil {
		t.Error("Country of an absent database: no error")
	}
	if _, err := geoip.ASN("testdata/README", "192.0.2.7"); err == nil {
		t.Error("ASN of a file that is no database: no error")
	}
}

// Issues #4724, #5161: a database that stays open answers from the file its path named at the last Refresh: one put in its place is read
// after the next, and one that is gone is an error until another is there.
func TestAnOpenDatabaseReadsTheFileThatReplacedIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	put := func(from string) {
		t.Helper()
		b, err := os.ReadFile(from)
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
	d := &geoip.Database{Path: path}
	defer d.Close()
	expect := func(when, want string, fails bool) {
		t.Helper()
		for range 2 {
			if got, err := d.Country("2.125.160.216"); got != want || (err != nil) != fails {
				t.Errorf("%s: %q, %v; want %q, an error: %t", when, got, err, want, fails)
			}
		}
	}
	refresh := func(when string, want, fails bool) {
		t.Helper()
		if changed, err := d.Refresh(); changed != want || (err != nil) != fails {
			t.Errorf("%s: changed %t, %v; want %t, an error: %t", when, changed, err, want, fails)
		}
	}
	expect("no database", "", true)
	put("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	expect("the first", "GB", false)
	refresh("the first is still there", false, false)
	put("testdata/asn-test.mmdb")
	expect("replaced, and not looked at", "GB", false)
	refresh("replaced", true, false)
	expect("one without the address", "", false)
	put("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	refresh("replaced again", true, false)
	expect("the first again", "GB", false)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	refresh("gone", true, true)
	expect("gone", "", true)
}
