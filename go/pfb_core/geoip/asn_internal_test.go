package geoip

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// asnRoot is an ASN database with one AS and a previous table beside it.
func asnRoot(t *testing.T) (a ASNTable, db string, log, errlog *strings.Builder) {
	root := t.TempDir()
	log, errlog = &strings.Builder{}, &strings.Builder{}
	a = ASNTable{Table: filepath.Join(root, "pfblockerng_asn.txt"), Now: time.Date(2026, 12, 27, 9, 30, 5, 0, time.UTC), Log: log, ErrLog: errlog}
	db = filepath.Join(root, "asn.mmdb")
	geoiptest.WriteASN(t, db, "1.0.0.0,1.0.0.255,AS13335,Cloudflare\n")
	os.WriteFile(a.Table, []byte("AS0 [ previous ]\n"), 0o644)
	return a, db, log, errlog
}

// Scenario Outline: the AS choices are made of the ASN database
// GIVEN a database of networks, each with its AS and the name of that AS
// WHEN the table is made
// THEN it has a line for each AS number, in the order of the numbers, and the Extras log says so.
func TestTheASNTableListsEachASOnce(t *testing.T) {
	for name, tc := range map[string]struct{ rows, want string }{
		"in number order, IPv4 and IPv6 alike": {
			"8.8.8.0,8.8.8.255,AS15169,Google LLC\n1.1.1.0,1.1.1.255,AS100,Hundred\n1.0.0.0,1.0.0.255,AS100,Hundred\n" +
				"2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,AS15169,Google LLC\n2001:db8::,2001:db8::ffff,AS9,Nine\n",
			"AS9 [ Nine ]\nAS100 [ Hundred ]\nAS15169 [ Google LLC ]\n"},
		"a comma of a name stays, a quote does not": {
			"1.0.0.0,1.0.0.255,AS1,The \"Best\", Net, Inc.\n", "AS1 [ The Best, Net, Inc. ]\n"},
		"a control character of a name is a space": {
			"1.0.0.0,1.0.0.255,AS1,Two\tWords\n", "AS1 [ Two Words ]\n"},
		"the first name of an AS with two": {
			"1.0.0.0,1.0.0.255,AS1,First\n2.0.0.0,2.0.0.255,AS1,Second\n", "AS1 [ First ]\n"},
		"an AS that has its name on a later network only": {
			"1.0.0.0,1.0.0.255,AS1\n2.0.0.0,2.0.0.255,AS1,Named\n", "AS1 [ Named ]\n"},
		"an AS without a name": {"1.0.0.0,1.0.0.255,AS1\n", "AS1 [  ]\n"},
		"a network without an AS number": {
			"1.0.0.0,1.0.0.255,,None\n2.0.0.0,2.0.0.255,ASx,Word\n2.0.1.0,2.0.1.255,64500,Digits\n3.0.0.0,3.0.0.255,AS99999999999,Long\n4.0.0.0,4.0.0.255,AS4294967295,Last\n",
			"AS4294967295 [ Last ]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			a, db, log, errlog := asnRoot(t)
			geoiptest.WriteASN(t, db, tc.rows)
			if !a.Run(t.Context(), db) {
				t.Errorf("Run = false; error log %q", errlog)
			}
			if got, _ := os.ReadFile(a.Table); string(got) != tc.want {
				t.Errorf("the table is %q, want %q", got, tc.want)
			}
			if want := "ASN Lookup Table has been updated [ 2026-12-27 09:30:05 ]\n"; log.String() != want || errlog.Len() != 0 {
				t.Errorf("Extras log = %q, want %q; error log = %q, want none", log, want, errlog)
			}
			if info, err := os.Stat(a.Table); err != nil || info.Mode().Perm() != 0o644 {
				t.Errorf("the table's mode is %v (%v), want 0644: the web pages read it", info.Mode(), err)
			}
		})
	}
}

// Scenario Outline: a database that gives no table leaves the previous one
// GIVEN a table in service
// WHEN the new table cannot be made or published
// THEN the previous table stays whole, no temporary file is left, and the error log says why.
func TestAFailedASNTableKeepsThePreviousOne(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil func(t *testing.T, db string)
		why   string
	}{
		"no database": {func(t *testing.T, db string) { os.WriteFile(db, []byte("start_ip,end_ip,asn\n"), 0o644) },
			"could not be read as an ASN database"},
		"a tree damaged after its first network": {func(t *testing.T, db string) {
			geoiptest.WriteASN(t, db, "1.0.0.0,1.0.0.255,AS1,One\n2.0.0.0,2.0.0.255,AS2,Two\n")
			geoiptest.DamageTree(t, db)
		}, "could not be read as an ASN database"},
		"no AS in it": {func(t *testing.T, db string) { geoiptest.WriteASN(t, db, "1.0.0.0,1.0.0.255,,None\n") },
			"could not be read as an ASN database"},
		"a FIFO, which would wait for a writer that never comes": {func(t *testing.T, db string) {
			os.Remove(db)
			if err := syscall.Mkfifo(db, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "could not be read as an ASN database"},
		"the rename is refused": {func(t *testing.T, _ string) {
			real := rename
			rename = func(string, string) error { return errors.New("rename refused") }
			t.Cleanup(func() { rename = real })
		}, "it could not be written"},
	} {
		t.Run(name, func(t *testing.T) {
			a, db, log, errlog := asnRoot(t)
			tc.spoil(t, db)
			if a.Run(t.Context(), db) {
				t.Error("Run = true, want false")
			}
			if got, _ := os.ReadFile(a.Table); string(got) != "AS0 [ previous ]\n" {
				t.Errorf("the table is %q, want the previous one", got)
			}
			if !strings.HasPrefix(errlog.String(), "ASN Lookup Table not updated, ") || !strings.Contains(errlog.String(), tc.why) || log.Len() != 0 {
				t.Errorf("error log = %q, want %q in it; Extras log = %q, want none", errlog, tc.why, log)
			}
			if entries, _ := os.ReadDir(filepath.Dir(db)); len(entries) != 2 {
				t.Errorf("the folder holds %d entries, want the database and the table only", len(entries))
			}
		})
	}
}

// Scenario: Core has no place for the AS choices (--asn-table is optional)
// GIVEN no table path
// WHEN a downloaded database is read
// THEN a whole one is good to publish and a damaged one is not.
func TestAnASNDatabaseIsCheckedWithoutATable(t *testing.T) {
	a, db, _, errlog := asnRoot(t)
	a.Table = ""
	if !a.Run(t.Context(), db) || errlog.Len() != 0 {
		t.Errorf("Run = false for a whole database, or an error line %q", errlog)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if a.Run(ended, db) {
		t.Error("Run = true though ctx has ended")
	}
	geoiptest.WriteASN(t, db, "1.0.0.0,1.0.0.255,AS1,One\n2.0.0.0,2.0.0.255,AS2,Two\n")
	geoiptest.DamageTree(t, db)
	if a.Run(t.Context(), db) {
		t.Error("Run = true for a damaged database")
	}
}

// Scenario: Core stops while the table is made
// GIVEN a run whose context has ended
// WHEN it makes the table
// THEN the previous table stays.
func TestACancelledASNTableKeepsThePreviousOne(t *testing.T) {
	a, db, _, _ := asnRoot(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if a.Run(ctx, db) {
		t.Error("Run = true, want false")
	}
	if got, _ := os.ReadFile(a.Table); string(got) != "AS0 [ previous ]\n" {
		t.Errorf("the table is %q, want the previous one", got)
	}
}

// Scenario: the networks of a database are read
// GIVEN a database with IPv4 and IPv6 ranges, one of them inside another
// WHEN its networks are read
// THEN each address has the AS of its smallest range, and an IPv4 network is an IPv4 prefix.
func TestEachASNetworkReadsEveryNetwork(t *testing.T) {
	db := filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, db, "198.51.100.0,198.51.100.255,AS1,One\n198.51.100.128,198.51.100.191,AS2,Two, Inc.\n2001:db8::,2001:db8::ffff,AS1,One\n")
	var got []string
	if err := EachASNetwork(db, func(asn, name string, n netip.Prefix) { got = append(got, n.String()+" "+asn+" "+name) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"198.51.100.0/25 AS1 One", "198.51.100.128/26 AS2 Two, Inc.", "198.51.100.192/26 AS1 One", "2001:db8::/112 AS1 One"}
	if !slices.Equal(got, want) {
		t.Errorf("networks = %q, want %q", got, want)
	}
}

// Scenario: the ASN data comes from IPinfo Lite, which splits the networks of an AS by country (issue #6251)
// GIVEN an AS whose networks have several countries, a neighbour of another AS, one that is no whole network with its neighbour, and a
// network of no AS
// WHEN the networks and the AS choices are read
// THEN the networks of an AS that are one together are one, that of no AS is left out, and the AS has its name.
func TestIPinfoLiteGivesTheASNetworksAndChoices(t *testing.T) {
	db, got := filepath.Join(t.TempDir(), "asn.mmdb"), ""
	geoiptest.WriteLite(t, db, `198.51.100.0/26,US,AS64500
198.51.100.64/26,CA,AS64500
198.51.100.128/25,DE,AS64500
198.51.101.0/25,US,AS64501
198.51.101.128/25,US,AS64500
198.51.102.0/24,CA,AS64500
203.0.113.0/24,US,
2001:db8::/33,US,AS64500
2001:db8:8000::/33,CA,AS64500
`)
	if err := EachASNetwork(db, func(asn, name string, network netip.Prefix) { got += asn + "|" + name + "|" + network.String() + "\n" }); err != nil {
		t.Fatal(err)
	}
	if want := `AS64500|Example, Inc.|198.51.100.0/24
AS64501|Example, Inc.|198.51.101.0/25
AS64500|Example, Inc.|198.51.101.128/25
AS64500|Example, Inc.|198.51.102.0/24
AS64500|Example, Inc.|2001:db8::/32
`; got != want {
		t.Errorf("the networks are\n%swant\n%s", got, want)
	}
	table := filepath.Join(t.TempDir(), "asn.txt")
	if !(ASNTable{Table: table, Now: time.Now()}).Run(t.Context(), db) {
		t.Fatal("no table was made")
	}
	if b, _ := os.ReadFile(table); string(b) != "AS64500 [ Example, Inc. ]\nAS64501 [ Example, Inc. ]\n" {
		t.Errorf("the table is %q", b)
	}
}

// Scenario: IPinfo Lite names an AS on a later network of it only (issue #6251)
// GIVEN two networks of an AS that are one together, the first with no name, and one apart from them
// WHEN the AS choices are made
// THEN the AS has the name.
func TestAnASOfIPinfoLiteHasTheNameOfALaterNetwork(t *testing.T) {
	db, table := filepath.Join(t.TempDir(), "asn.mmdb"), filepath.Join(t.TempDir(), "asn.txt")
	network := func(prefix, country string, name map[string]any) geoiptest.Network {
		record := map[string]any{"country_code": country, "asn": "AS64500"}
		maps.Copy(record, name)
		return geoiptest.Network{Prefix: netip.MustParsePrefix(prefix), Record: record}
	}
	named := map[string]any{"as_name": "Example, Inc."}
	geoiptest.Write(t, db, []any{"en"}, []geoiptest.Network{network("198.51.100.0/25", "US", nil), network("198.51.100.128/25", "CA", named),
		network("203.0.113.0/24", "US", named)})
	if !(ASNTable{Table: table, Now: time.Now()}).Run(t.Context(), db) {
		t.Fatal("no table was made")
	}
	if b, _ := os.ReadFile(table); string(b) != "AS64500 [ Example, Inc. ]\n" {
		t.Errorf("the table is %q, want the name", b)
	}
}

// Scenario Outline: only IPinfo Lite splits the networks of an AS by country (issue #6251)
// GIVEN a database of another source, with neighbouring networks of one AS
// WHEN its networks are read
// THEN each is as the source has it, with its own name: IP Reputation counts the entries of a list, and a list's script reads them.
func TestTheNetworksOfOtherSourcesAreNotJoined(t *testing.T) {
	for name, record := range map[string]func(name string) map[string]any{
		"the former asn.mmdb": func(name string) map[string]any { return map[string]any{"asn": "AS64500", "name": name, "domain": ""} },
		"IP2Location": func(name string) map[string]any {
			return map[string]any{"autonomous_system_number": 64500, "autonomous_system_organization": name}
		},
	} {
		t.Run(name, func(t *testing.T) {
			db, got := filepath.Join(t.TempDir(), "asn.mmdb"), ""
			geoiptest.Write(t, db, []any{"en"}, []geoiptest.Network{{Prefix: netip.MustParsePrefix("198.51.100.0/25"), Record: record("One")},
				{Prefix: netip.MustParsePrefix("198.51.100.128/25"), Record: record("Two")}})
			if err := EachASNetwork(db, func(asn, name string, network netip.Prefix) { got += asn + "|" + name + "|" + network.String() + "\n" }); err != nil {
				t.Fatal(err)
			}
			if want := "AS64500|One|198.51.100.0/25\nAS64500|Two|198.51.100.128/25\n"; got != want {
				t.Errorf("the networks are\n%swant\n%s", got, want)
			}
		})
	}
}

// A small crafted database whose nodes share their subtrees has 2^24 networks: it is read to a limit, and refused (#6750).
func TestACraftedASNDatabaseIsNotReadForever(t *testing.T) {
	db := filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.ShareTree(t, db, geoiptest.WriteASN, "1.0.0.0,1.0.0.255,AS64500,Example\n")
	n := 0
	err := EachASNetwork(db, func(string, string, netip.Prefix) { n++ })
	if err == nil || !strings.Contains(err.Error(), "too many networks") || n > minNetworkLimit {
		t.Errorf("%d networks and %v, want too many networks after at most %d", n, err, minNetworkLimit)
	}
}

// The limit grows with the database, so a large real one is read whole.
func TestTheLimitOfNetworksGrowsWithTheDatabase(t *testing.T) {
	r := &maxminddb.Reader{}
	for nodes, want := range map[uint]int{120: 1 << 20, 1_000_000: 128_000_000} {
		r.Metadata.NodeCount = nodes
		if got := maxNetworks(r); got != want {
			t.Errorf("a database of %d nodes: at most %d networks, want %d", nodes, got, want)
		}
	}
}
