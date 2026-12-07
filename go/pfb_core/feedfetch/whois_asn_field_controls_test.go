package feedfetch_test

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4473 (PR #4481 delta review N2), controls of the asn column read by bytes: each IPv4 run is of an AS whose rows
// are all IPv6, so an AS the asn column names is the exclusive no-prefix outcome and one it does not name fails.
func TestWhoisReadsTheASNColumnOfEachRowShape(t *testing.T) {
	for _, tc := range []struct {
		name, csv string
		named     bool
	}{
		{"CRLF rows, a name with escaped quotes",
			"start_ip,end_ip,asn,name,domain\r\n2001:db8:2::,2001:db8:2::ffff,AS64502,\"Foo \"\"Bar\"\" Inc\",foobar.example\r\n", true},
		{"a quoted asn field, the AS also inside the name",
			"2001:db8:2::,2001:db8:2::ffff,\"AS64502\",\"Peer,AS64502,Co\",peer.example\n", true},
		{"a longer AS in the asn column, the AS only inside the name",
			"2001:db8:2::,2001:db8:2::ffff,AS645020,\"Peer,AS64502,Co\",peer.example\n", false},
		{"a longer quoted AS in the asn column, the AS only inside the name",
			"2001:db8:2::,2001:db8:2::ffff,\"AS645020\",\"Peer,AS64502,Co\",peer.example\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, _ := whoisFixture(t)
			if err := os.WriteFile(f.ASNCSV, []byte(tc.csv), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64502", IPv6: false})
			var want []string
			if tc.named {
				want = []string{"AS64502"}
			}
			if res.NoPrefixesOnly != tc.named || res.Failed == tc.named || !reflect.DeepEqual(res.NoPrefixes, want) {
				t.Errorf("NoPrefixesOnly=%v Failed=%v NoPrefixes=%q, want the asn column naming AS64502 = %v", res.NoPrefixesOnly,
					res.Failed, res.NoPrefixes, tc.named)
			}
		})
	}
}
