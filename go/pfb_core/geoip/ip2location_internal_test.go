package geoip

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// The databases of IP2Location LITE have the fields of GeoLite2, and fewer of them (issue #291).

// Scenario: IP2Location names no other country of registration, no proxy and no satellite provider, and has names of its own.
//
// Given its database, when the lists are made, then the pages offer every country under the names of Core's own table, whatever the database
// calls it; neighbouring networks of a country are one entry; the entries that only MaxMind can fill, and a country that the database does not
// have, are there without a network; and the generation says what it was made from.
func TestTheListsOfIP2LocationHaveCoresNames(t *testing.T) {
	c, b := conversionRoot(t, testNetworks)
	c.DB, c.Locale = filepath.Join(filepath.Dir(c.DB), "ip2location_lite.mmdb"), IP2Location
	country := func(code string) map[string]any {
		return map[string]any{"geoname_id": 1, "iso_code": code, "names": map[string]any{"en": "Name of " + code}}
	}
	var networks []geoiptest.Network
	for prefix, code := range map[string]string{"3.0.0.0/16": "US", "3.1.0.0/16": "US", "1.0.1.0/24": "CN", "2600::/12": "US", "198.51.100.0/24": "QQ"} {
		networks = append(networks, geoiptest.Network{Prefix: netip.MustParsePrefix(prefix), Record: map[string]any{
			"continent": map[string]any{"code": "NA", "geoname_id": 1, "names": map[string]any{"en": "A continent"}}, "country": country(code), "registered_country": country(code)}})
	}
	geoiptest.Write(t, c.DB, []any{"en"}, networks)
	if !c.Run(t.Context()) {
		t.Fatalf("the conversion failed: %s", b)
	}
	rows := map[string]map[string]any{}
	for _, r := range catalogRows(t, c) {
		if r["kind"] == "country" && r["family"] == 4.0 {
			rows[r["page"].(string)+" "+r["iso"].(string)] = r
		}
	}
	for key, want := range map[string]struct {
		country  string
		networks float64
	}{
		"North_America US":          {"United States [6252001]", 1},
		"North_America US_rep":      {"United States [6252001]", 0},
		"Asia CN":                   {"China [1814991]", 1},
		"Europe XK":                 {"Kosovo [831053]", 0},
		"Proxy_and_Satellite A1_US": {"Proxy", 0},
	} {
		if r := rows[key]; r == nil || r["country"] != want.country || r["networks"] != want.networks {
			t.Errorf("%s is %v, want %+v", key, r, want)
		}
	}
	for name, want := range map[string]string{"US_v4": "3.0.0.0/15\n", "US_v6": "2600::/12\n", "US_rep_v4": "", "XK_v4": "", "A1_US_v4": ""} {
		if got := published(t, c, name+".txt"); got != want {
			t.Errorf("%s has %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(b.String(), "Unknown country code [ QQ ]") {
		t.Errorf("the log does not name the code that Core does not know: %s", b)
	}
	if got := published(t, c, ".geoip_locale"); got != "ip2location\n" {
		t.Errorf("the generation says it was made from %q", got)
	}
	if got := published(t, c, "Asia_v4.txt"); !strings.HasPrefix(got, "# Generated from IP2Location LITE on: ") {
		t.Errorf("the continent file begins with %.60q", got)
	}
	if b, err := os.ReadFile(filepath.Join(c.LogDir, "maxmind_ver")); err != nil || !strings.HasPrefix(string(b), "IP2Location LITE Date/Time Stamp\nLast-Modified: ") {
		t.Errorf("maxmind_ver is %q, %v", b, err)
	}
}

// Scenario: a database that names no country is refused under the name of its source.
func TestADatabaseWithoutCountriesIsRefusedAsIP2Locations(t *testing.T) {
	c, b := conversionRoot(t, testNetworks)
	c.Locale = IP2Location
	geoiptest.WriteLite(t, c.DB, "3.0.0.0/15,US,AS1\n")
	if c.Run(t.Context()) || !strings.Contains(b.String(), "IP2LOCATION UPDATE FAIL") {
		t.Errorf("a database of IPinfo was converted as IP2Location's: %s", b)
	}
	assertPrevious(t, c)
}

// ip2locationASN writes a database shaped like IP2Location's LITE ASN database: a number and a name, "-" for one it does not know.
func ip2locationASN(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	var networks []geoiptest.Network
	for prefix, as := range map[string]struct {
		number int
		name   string
	}{"192.0.2.0/24": {64500, "Example, Inc."}, "2001:db8::/32": {64501, "Exämple Net"}, "203.0.113.0/24": {64502, "-"}} {
		networks = append(networks, geoiptest.Network{Prefix: netip.MustParsePrefix(prefix),
			Record: map[string]any{"autonomous_system_number": as.number, "autonomous_system_organization": as.name}})
	}
	geoiptest.Write(t, path, []any{"en"}, networks)
	return path
}

// Scenario: the AS lookups answer from IP2Location's database as from IPinfo's: the same blob, whose domain is empty, as the database has none.
func TestIP2LocationAnswersTheASLookups(t *testing.T) {
	db := ip2locationASN(t)
	for ip, want := range map[string]string{
		"192.0.2.7":    "  ASN:  AS64500 | domain:  | name:  Example Inc. |",
		"2001:db8::1":  "  ASN:  AS64501 | domain:  | name:  Exämple Net |",
		"203.0.113.9":  "  ASN:  AS64502 | domain:  | name:  |",
		"198.51.100.1": "",
	} {
		if got, err := ASN(db, ip); got != want || err != nil {
			t.Errorf("ASN(%q) = %q, %v; want %q, nil", ip, got, err, want)
		}
	}
}

// Scenario: the AS lists and the AS choices are made of IP2Location's database too.
func TestIP2LocationGivesTheASNetworksAndChoices(t *testing.T) {
	db, got := ip2locationASN(t), ""
	if err := EachASNetwork(db, func(asn, name string, network netip.Prefix) { got += asn + "|" + name + "|" + network.String() + "\n" }); err != nil {
		t.Fatal(err)
	}
	if want := "AS64500|Example, Inc.|192.0.2.0/24\nAS64502||203.0.113.0/24\nAS64501|Exämple Net|2001:db8::/32\n"; got != want {
		t.Errorf("the networks are\n%swant\n%s", got, want)
	}
	table := filepath.Join(t.TempDir(), "asn.txt")
	if !(ASNTable{Table: table, Now: time.Now()}).Run(t.Context(), db) {
		t.Fatal("no table was made")
	}
	if b, _ := os.ReadFile(table); string(b) != "AS64500 [ Example, Inc. ]\nAS64501 [ Exämple Net ]\nAS64502 [  ]\n" {
		t.Errorf("the table is %q", b)
	}
}
