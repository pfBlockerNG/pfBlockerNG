package unboundacl

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// Scenario: pfSense grants the interfaces pfB-DNS serves in the include of the Outpost's clause, and the admin refuses one of
// those subnets in Custom Options. The clause repeats the admin's row after its include, so the Resolver applies the admin's
// refuse (the last row for a netblock wins), and the gateway, which answers by the rows the Outpost walks out of that config,
// refuses that subnet too. The clause is the one PfbCoreIncludeHookTest pins the hook's output to.
func TestTheAdminsOwnRowForAPrefixWinsOverTheGrantForItAtTheGateway(t *testing.T) {
	clause, err := os.ReadFile("../../../tests/dns_proxy/fixtures/resolver_clause.conf")
	if err != nil {
		t.Fatal(err)
	}
	const grantsAt = "include: /var/unbound/pfb/access_lists.conf"
	if !strings.Contains(string(clause), grantsAt) || !strings.Contains(string(clause), "access-control: 192.0.2.0/24 refuse") {
		t.Fatalf("the clause fixture no longer has the include of the grants and the admin's refuse after it:\n%s", clause)
	}
	dir := t.TempDir()
	grants := filepath.Join(dir, "access_lists.conf")
	if err := os.WriteFile(grants, []byte("access-control: 192.0.2.0/24 allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("192.0.2.7")
	gateway := func(conf string) ACLAction {
		t.Helper()
		path := filepath.Join(dir, "unbound.conf")
		if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		w := New(path, t.Logf)
		w.Refresh()
		acl := &dns.ACL{}
		acl.Set(w.Section())
		return acl.Lookup(client)
	}

	// Given the grant alone, the subnet is allowed
	if got := gateway("server:\ninclude: " + grants + "\n"); got != ACLForward {
		t.Fatalf("with pfSense's grant alone the gateway's action for %s is %v, want forward", client, got)
	}
	// When the Resolver is generated with the admin's refuse and the clause, the admin's refuse is what the gateway applies
	if got := gateway(strings.Replace(string(clause), grantsAt, "include: "+grants, 1)); got != ACLRefuse {
		t.Fatalf("with the admin's refuse repeated after the grants the gateway's action for %s is %v, want refuse", client, got)
	}
}

// Scenario: the admin refuses a subnet pfB-DNS serves in an Access List instead. pfSense writes the Access Lists' rows into
// the same access_lists.conf as its grants, after them (unbound_acls_config: the automatic rows, then each list under its
// name as a comment), so the admin's row is again the last for that netblock, and the gateway refuses the subnet too.
func TestTheAdminsAccessListRowForAPrefixWinsOverTheGrantForItAtTheGateway(t *testing.T) {
	dir := t.TempDir()
	grants := filepath.Join(dir, "access_lists.conf")
	if err := os.WriteFile(grants, []byte("access-control: 127.0.0.1/32 allow_snoop\naccess-control: ::1 allow_snoop\n"+
		"access-control: 192.0.2.0/24 allow \n#Guests\naccess-control: 192.0.2.0/24 refuse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:\ninclude: "+grants+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := New(conf, t.Logf)
	w.Refresh()
	acl := &dns.ACL{}
	acl.Set(w.Section())
	if got := acl.Lookup(netip.MustParseAddr("192.0.2.7")); got != ACLRefuse {
		t.Fatalf("with the Access List's refuse after the grant the gateway's action for 192.0.2.7 is %v, want refuse", got)
	}
}
