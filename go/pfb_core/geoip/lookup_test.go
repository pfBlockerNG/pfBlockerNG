package geoip_test

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// The filterlog daemon's GeoIP column (#4322): the country's ISO code, "" for an address the database does not hold or
// a host that is not an address, so the daemon writes Unk.
func TestCountryIsTheISOCodeTheDatabaseHolds(t *testing.T) {
	const db = "../dns/decider/testdata/GeoLite2-Country-Test.mmdb"
	for ip, want := range map[string]string{"2.125.160.216": "GB", "2001:218::1": "JP", "10.0.0.1": "", "bogus": ""} {
		if got, err := geoip.Country(db, ip); got != want || err != nil {
			t.Errorf("Country(%q) = %q, %v; want %q, nil", ip, got, err, want)
		}
	}
}

// The filterlog daemon's ASN blob (#4322) is what the former `pfblockerng.sh iptoasn` printed, byte for byte (its
// mmdblookup pipeline run over asn-test.mmdb), so asncache rows, the syslog asn= value and the three ASN CSV columns stay
// as they were; "" for an address the database does not hold or a host that is not an address, which the daemon reports
// as Unknown.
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

// A database that cannot be read is an error, not an empty answer.
func TestALookupInADatabaseThatCannotBeReadFails(t *testing.T) {
	if _, err := geoip.Country("testdata/absent.mmdb", "192.0.2.7"); err == nil {
		t.Error("Country of an absent database: no error")
	}
	if _, err := geoip.ASN("testdata/README", "192.0.2.7"); err == nil {
		t.Error("ASN of a file that is no database: no error")
	}
}
