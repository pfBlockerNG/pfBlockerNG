package main

import (
	"bytes"
	"strings"
	"testing"
)

// --mmdb-lookup (#4322): the filterlog daemon's GeoIP and ASN columns, one answer line on stdout; an address the database
// does not hold is an empty line, which the daemon reports as Unk or Unknown.
func TestMmdbLookupPrintsTheAnswerLine(t *testing.T) {
	for _, tc := range []struct{ kind, db, ip, out string }{
		{"country", "dns/decider/testdata/GeoLite2-Country-Test.mmdb", "2.125.160.216", "GB\n"},
		{"asn", "geoip/testdata/asn-test.mmdb", "192.0.2.7", "  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |\n"},
		{"asn", "geoip/testdata/asn-test.mmdb", "198.51.100.1", "\n"},
	} {
		var stdout, stderr bytes.Buffer
		if code := mmdbLookup(tc.kind, tc.db, tc.ip, &stdout, &stderr); code != 0 || stdout.String() != tc.out || stderr.Len() != 0 {
			t.Errorf("mmdbLookup(%s, %s) = %d, %q, %q; want 0, %q, \"\"", tc.kind, tc.ip, code, stdout.String(), stderr.String(), tc.out)
		}
	}
}

// A database that cannot be read or looked up in is exit 1 with the reason on stderr and nothing on stdout.
func TestMmdbLookupOfADatabaseThatCannotBeReadIsExit1(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := mmdbLookup("asn", "geoip/testdata/absent.mmdb", "192.0.2.7", &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || stderr.String() != "pfb-core: open geoip/testdata/absent.mmdb: no such file or directory\n" {
		t.Errorf("mmdbLookup of an absent database = %d, %q, %q; want 1, \"\", the reason", code, stdout.String(), stderr.String())
	}
}

// A usage error is 2, as for every other mode: an unknown kind, a missing or extra argument, or another mode's flag.
func TestMmdbLookupUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"--mmdb-lookup", "city", "db", "192.0.2.7"}, {"--mmdb-lookup", "asn", "db"},
		{"--mmdb-lookup", "asn", "db", "192.0.2.7", "extra"}, {"--mmdb-lookup", "asn", "--check-regex", "db", "192.0.2.7"}} {
		var stderr bytes.Buffer
		if code := run(t.Context(), args, &stderr); code != 2 || !strings.Contains(stderr.String(), "--mmdb-lookup country|asn DB IP") {
			t.Errorf("run(%q) = %d, %q; want 2 and the usage", args, code, stderr.String())
		}
	}
}
