package unboundacl

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// Fuzz target for Unbound's config rows. `go test` runs it over the corpus committed in testdata/fuzz/FuzzACLRow/ (the run-gates
// Go step does that); `go test -fuzz=FuzzACLRow -fuzztime=30s` explores from it. A crasher the fuzzer finds is minimised into the
// same directory and stays a regression test.

// An access-control or implicit-allow row either parses to a netblock with no host bits and no zone, and to an action
// in Core's vocabulary, or it is ignored; and Core's ACL set from what parsed answers every address with a known action.
func FuzzACLRow(f *testing.F) {
	f.Add("access-control-view:10.0.0.0/8 my%view")
	f.Fuzz(func(t *testing.T, row string) {
		s := platform.ACLs{Section: platform.Section{State: platform.Loaded}}
		if prefix, action, ok := parseACLLine(row); ok {
			requireNetblock(t, row, prefix)
			requireNoZone(t, row)
			if action != platform.Allow && action != platform.Refuse && action != platform.Deny {
				t.Fatalf("%q parsed to the action %q, which Core does not know", row, action)
			}
			s.Rows = append(s.Rows, platform.ACLRow{Netblock: prefix, Action: action})
		}
		if prefix, ok := parseImplicitRow(row); ok {
			requireNetblock(t, row, prefix)
			requireNoZone(t, row)
			s.Rows = append(s.Rows, platform.ACLRow{Netblock: prefix, Action: platform.Allow})
		}
		var a dns.ACL
		a.Set(s)
		for _, client := range []string{"127.0.0.1", "::1", "192.0.2.7", "2001:db8::7", "0.0.0.0", "::"} {
			if action := a.Lookup(netip.MustParseAddr(client)); action != dns.ACLForward && action != dns.ACLDrop && action != dns.ACLRefuse {
				t.Fatalf("the ACL set from %q answered %s with the unknown action %d", row, client, action)
			}
		}
	})
}

// A netblock with a zone (fe80::1%eth0) names an interface of the gateway's host, not a client: a Prefix cannot even
// carry the zone, so it shows only as a row that parsed at all.
func requireNoZone(t *testing.T, row string) {
	t.Helper()
	words, _ := aclWords(row)
	if _, netblock, _, _ := ruleHead(words); strings.Contains(unquote(netblock), "%") {
		t.Fatalf("%q parsed although its netblock has a zone", row)
	}
}

func requireNetblock(t *testing.T, row string, p netip.Prefix) {
	t.Helper()
	if !p.IsValid() || p != p.Masked() || p.Addr().Zone() != "" {
		t.Fatalf("%q parsed to %v: not a masked, zoneless, valid netblock", row, p)
	}
}
