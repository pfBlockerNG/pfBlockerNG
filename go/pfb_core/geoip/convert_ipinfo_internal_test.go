package geoip

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// liteRoot is conversionRoot with a database of IPinfo Lite.
func liteRoot(t *testing.T, networks string) (c Conversion, log func() string) {
	t.Helper()
	c, b := conversionRoot(t, testNetworks)
	c.DB, c.Locale = filepath.Join(filepath.Dir(c.DB), "ipinfo_lite.mmdb"), IPinfo
	geoiptest.WriteLite(t, c.DB, networks)
	return c, b.String
}

func published(t *testing.T, c Conversion, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(c.CCDir, name))
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

// Scenario: IPinfo splits a country's networks by AS, and a list has the networks of the country.
//
// Given networks of one country that are neighbours, when the lists are made, then those that make one network are one entry, over several
// steps too; and a neighbour in another country, one that does not make a whole network with it, or one of the other family stays apart.
func TestNeighbouringNetworksOfACountryAreOneEntry(t *testing.T) {
	for _, tc := range []struct{ name, networks, v4, v6 string }{
		{"two halves", "198.51.100.0/25,US,AS1\n198.51.100.128/25,US,AS2\n", "198.51.100.0/24\n", ""},
		{"in steps, the small ones last", "198.51.100.0/25,US,AS1\n198.51.100.128/26,US,AS2\n198.51.100.192/27,US,AS3\n198.51.100.224/27,US,AS4\n", "198.51.100.0/24\n", ""},
		{"in steps, the small ones first", "198.51.100.0/27,US,AS1\n198.51.100.32/27,US,AS2\n198.51.100.64/26,US,AS3\n198.51.100.128/25,US,AS4\n", "198.51.100.0/24\n", ""},
		{"neighbours that are no whole network", "198.51.100.64/26,US,AS1\n198.51.100.128/26,US,AS2\n", "198.51.100.64/26\n198.51.100.128/26\n", ""},
		{"another country between", "198.51.100.0/26,US,AS1\n198.51.100.64/26,DE,AS1\n198.51.100.128/25,US,AS2\n", "198.51.100.0/26\n198.51.100.128/25\n", ""},
		{"a gap", "198.51.100.0/26,US,AS1\n198.51.100.128/25,US,AS2\n", "198.51.100.0/26\n198.51.100.128/25\n", ""},
		{"one address each", "198.51.100.6/32,US,AS1\n198.51.100.7/32,US,AS2\n", "198.51.100.6/31\n", ""},
		{"IPv6", "2001:db8::/33,US,AS1\n2001:db8:8000::/33,US,AS2\n2001:dba::/32,US,AS2\n", "", "2001:db8::/32\n2001:dba::/32\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, log := liteRoot(t, tc.networks)
			if !c.Run(t.Context()) {
				t.Fatalf("the conversion failed: %s", log())
			}
			if v4, v6 := published(t, c, "US_v4.txt"), published(t, c, "US_v6.txt"); v4 != tc.v4 || v6 != tc.v6 {
				t.Errorf("US has %q and %q, want %q and %q", v4, v6, tc.v4, tc.v6)
			}
		})
	}
}

// Scenario: IPinfo Lite names no registered country, and its names are English alone.
//
// Given its database, when the lists are made, then the pages offer every country under the names of Core's own table, with its networks, the
// entries that only MaxMind can fill are there without a network, and the generation says what it was made from.
func TestTheListsOfIPinfoHaveCoresNames(t *testing.T) {
	c, log := liteRoot(t, "3.0.0.0/15,US,AS1\n1.0.1.0/24,CN,AS2\n2600::/12,US,AS1\n2001:db8::/32,KP,AS3\n")
	if !c.Run(t.Context()) {
		t.Fatalf("the conversion failed: %s", log())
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
		"North_America US":              {"United States [6252001]", 1},
		"North_America US_rep":          {"United States [6252001]", 0},
		"Asia CN":                       {"China [1814991]", 1},
		"Europe DE":                     {"Germany [2921044]", 0},
		"Top_Spammers CN":               {"China (1814991)", 1},
		"Top_Spammers CN_rep":           {"China (1814991)", 0},
		"Asia KP_rep":                   {"North Korea [1873107]", 0}, // a country with IPv6 networks alone
		"Proxy_and_Satellite A1_US_rep": {"Proxy", 0},
		"Proxy_and_Satellite A1_US":     {"Proxy", 0},
		"Proxy_and_Satellite A2_DE":     {"Satellite", 0},
	} {
		if r := rows[key]; r == nil || r["country"] != want.country || r["networks"] != want.networks {
			t.Errorf("%s is %v, want %+v", key, r, want)
		}
	}
	for _, name := range []string{"US_rep", "KP_rep", "A1_US", "A2_DE", "A1"} { // a list that is not there would leave MaxMind's in use
		if got := published(t, c, name+"_v4.txt"); got != "" {
			t.Errorf("%s has %q, want no network", name, got)
		}
	}
	if got := published(t, c, ".geoip_locale"); got != "ipinfo\n" {
		t.Errorf("the generation says it was made from %q", got)
	}
	if got := published(t, c, "Asia_v4.txt"); !strings.HasPrefix(got, "# Generated from IPinfo Lite on: ") {
		t.Errorf("the continent file begins with %.60q", got)
	}
	if b, err := os.ReadFile(filepath.Join(c.LogDir, "maxmind_ver")); err != nil || !strings.HasPrefix(string(b), "IPinfo Lite Date/Time Stamp\nLast-Modified: ") {
		t.Errorf("maxmind_ver is %q, %v", b, err)
	}
}

// Scenario: a network whose country Core does not know is in no list, and the log says so once.
func TestACountryThatCoreDoesNotKnowIsLogged(t *testing.T) {
	c, log := liteRoot(t, "3.0.0.0/15,US,AS1\n198.51.100.0/24,QQ,AS2\n203.0.113.0/24,QQ,AS3\n")
	if !c.Run(t.Context()) {
		t.Fatalf("the conversion failed: %s", log())
	}
	if n := strings.Count(log(), "Unknown country code [ QQ ]"); n != 1 {
		t.Errorf("the log names the code %d times: %s", n, log())
	}
}

// Scenario: a database that is not of the source in the settings makes no lists.
func TestADatabaseOfAnotherSourceMakesNoLists(t *testing.T) {
	c, log := liteRoot(t, "3.0.0.0/15,US,AS1\n")
	geoiptest.WriteCountries(t, c.DB, testNetworks)
	if c.Run(t.Context()) || !strings.Contains(log(), "UPDATE FAIL") {
		t.Errorf("a database of MaxMind was converted as IPinfo's: %s", log())
	}
	assertPrevious(t, c)
}

// Scenario: the lists and the database that the lookups read change together.
//
// Given a database in the share, reached through a link as a download leaves it, when its lists are published, then their folder holds that
// same database, which stays when the share's is replaced; and a conversion that fails leaves the former folder with its own.
func TestAGenerationHoldsTheDatabaseItWasMadeFrom(t *testing.T) {
	c, log := conversionRoot(t, testNetworks)
	real := c.DB + ".download"
	if err := os.Rename(c.DB, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(real), c.DB); err != nil {
		t.Fatal(err)
	}
	if !c.Run(t.Context()) {
		t.Fatalf("the conversion failed: %s", log)
	}
	lookup := filepath.Join(c.CCDir, Lookup)
	if info, err := os.Lstat(lookup); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the lookup database is %v, %v; want a file", info, err)
	}
	if err := os.WriteFile(real+".new", []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(real+".new", real); err != nil {
		t.Fatal(err)
	}
	if c.Run(t.Context()) {
		t.Fatal("a damaged database was converted")
	}
	if code, err := Country(lookup, "1.0.1.9"); code != "CN" || err != nil {
		t.Errorf("the lookup answers %q, %v; want CN", code, err)
	}
}
