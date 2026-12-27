package feedfetch_test

import (
	"os"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Issue #4605: an AS entry takes the networks of that AS and no others, whatever the name of another AS is.
func TestWhoisCollectsOnlyTheNetworksOfTheASItself(t *testing.T) {
	const rows = "10.0.0.0,10.0.0.255,AS64500,Example Net\n192.0.2.0,192.0.2.255,AS64501,AS64500\n" +
		"198.51.100.0,198.51.100.255,AS64502,Foo,AS64500,Bar\n172.16.0.0,172.16.0.255,AS164500,Prefix Net\n172.16.1.0,172.16.1.255,AS6450012,Long Net\n"
	f, feed, orig := whoisFixture(t)
	geoiptest.WriteASN(t, f.ASNDB, rows)
	res := f.Whois(t.Context(), feed, feedfetch.WhoisRequest{List: "AS64500"})
	if got, _ := os.ReadFile(orig); !res.Found || res.Failed || string(got) != "10.0.0.0/24\n" {
		t.Errorf("Found=%v Failed=%v copy=%q, want AS64500's own network; log:\n%s", res.Found, res.Failed, got, res.Log)
	}
}

// Scenario: a new ASN database is there between two lists of an Update
// GIVEN a list that took its AS from one database
// WHEN another database takes its place, and the list is made again
// THEN it has the networks of the new one.
func TestWhoisReadsANewASNDatabase(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	for _, tc := range []struct{ rows, want string }{
		{"198.51.100.0,198.51.100.255,AS64500\n", "198.51.100.0/24\n"},
		{"203.0.113.0,203.0.113.255,AS64500\n", "203.0.113.0/24\n"},
	} {
		geoiptest.WriteASN(t, f.ASNDB, tc.rows)
		if err := os.Chtimes(f.ASNDB, time.Unix(1, 0), time.Unix(1, 0)); err != nil { // of the same size and time: only the file is another
			t.Fatal(err)
		}
		f.Whois(t.Context(), feed, feedfetch.WhoisRequest{List: "AS64500"})
		if got, _ := os.ReadFile(orig); string(got) != tc.want {
			t.Errorf("the copy is %q, want %q", got, tc.want)
		}
	}
}

// Scenario: an Update has many AS entries
// GIVEN an AS entry that was read from the database
// WHEN the next one is read, of the same file by its time and size
// THEN its networks come from the first reading: the file, whose bytes are spoiled here, is not read again.
func TestWhoisReadsTheASNDatabaseOnceForAllEntries(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	geoiptest.WriteASN(t, f.ASNDB, noPrefixRows)
	f.Whois(t.Context(), feed, feedfetch.WhoisRequest{List: "AS64501", IPv6: true})
	info, err := os.Stat(f.ASNDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.ASNDB, make([]byte, info.Size()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(f.ASNDB, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(t.Context(), feed, feedfetch.WhoisRequest{List: "AS64500"})
	if got, _ := os.ReadFile(orig); !res.Found || string(got) != "203.0.113.0/24\n" {
		t.Errorf("Found=%v copy=%q, want AS64500's network of the first reading; log:\n%s", res.Found, got, res.Log)
	}
}
