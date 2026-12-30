package platform

import (
	"errors"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
)

// Scenario (#4448): Core reads version 1 only, and refuses a section state it does not know; a section left out is absent.
func TestDecodeRefusesAnotherVersionOrAnUnknownState(t *testing.T) {
	for doc, want := range map[string]string{
		`{"version":2}`: "version is 2",
		`{"version":1,"dns":{"dhcp":{"leases":{"v6":{"state":"stale"}}}}}`: `dhcp.leases.v6 section has the unknown state "stale"`,
		`{"version":1,"firewall":{"state":"stale"}}`:                       `firewall section has the unknown state "stale"`,
		`[]`: "the platform document",
	} {
		if _, err := Decode([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Decode(%s) = %v, want an error naming %q", doc, err, want)
		}
	}
	d, err := Decode([]byte(`{"version":1}`))
	if err != nil || !d.DNS.Interfaces.Good() || d.DNS.Interfaces.State != "" {
		t.Errorf("a document of no section = %+v, %v; want every section absent (good)", d, err)
	}
}

// Scenario (#4448): the facts make their sections loaded and give themselves back whole; facts that failed fail each section.
func TestTheFactsRoundTripThroughTheirSections(t *testing.T) {
	f := dnslisten.Facts{Interfaces: map[string]dnslisten.Interface{"lan": {State: "up", Addresses: []string{"192.168.1.1"}}},
		Resolver: dnslisten.Resolver{Enabled: true, Port: "53"}, System: dnslisten.System{Domain: "home.arpa"},
		HostOverrides: []dnslisten.HostOverride{{Host: "nas"}}, DomainOverrides: []dnslisten.DomainOverride{{Domain: "corp"}},
		StaticMaps: []dnslisten.StaticMap{{Hostname: "printer"}}}
	var d DNS
	d.SetFacts(f, nil)
	if d.Interfaces.State != Loaded || d.Overrides.State != Loaded || d.DHCP.Static.State != Loaded {
		t.Errorf("the facts' sections = %+v, want loaded", d)
	}
	if got := d.Facts(); got.Interfaces["lan"].Addresses[0] != "192.168.1.1" || !got.Resolver.Enabled || got.System.Domain != "home.arpa" ||
		got.HostOverrides[0].Host != "nas" || got.DomainOverrides[0].Domain != "corp" || got.StaticMaps[0].Hostname != "printer" {
		t.Errorf("the facts back = %+v, want those set", got)
	}
	d.SetFacts(dnslisten.Facts{}, errors.New("no reply"))
	for _, s := range []Section{d.Interfaces.Section, d.Resolver.Section, d.System.Section, d.Overrides.Section, d.DHCP.Static.Section} {
		if s.State != Failed || s.Reason != "no reply" || s.Good() {
			t.Errorf("a section of failed facts = %+v, want failed with the reason", s)
		}
	}
}

// Scenario (#4448): data comes only with a loaded section; a failed or absent section that carries some is read without it.
func TestASectionThatIsNotLoadedKeepsNoData(t *testing.T) {
	d, err := Decode([]byte(`{"version":1,"dns":{
		"overrides":{"state":"failed","reason":"x","hosts":[{"host":"nas","domain":"home.arpa","addresses":["192.168.1.10"]}]},
		"dhcp":{"leases":{"v4":{"state":"absent","leases":[{"hostname":"phone","address":"192.168.1.50"}]},
		"v6":{"state":"loaded","leases":[{"hostname":"tv","address":"fd00::7"}]}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if o := d.DNS.Overrides; o.Hosts != nil || o.State != Failed || o.Reason != "x" {
		t.Errorf("failed overrides = %+v, want the failure without its hosts", o)
	}
	if l := d.DNS.DHCP.Leases.V4; l.Leases != nil || l.State != Absent {
		t.Errorf("absent v4 leases = %+v, want none", l)
	}
	if l := d.DNS.DHCP.Leases.V6; len(l.Leases) != 1 {
		t.Errorf("loaded v6 leases = %+v, want its lease", l)
	}
}

// Scenario (#4448): an ACL row Core cannot read, by its action or its netblock, refuses the whole document, so that Core keeps its
// last good ACL rather than serve one with a row missing; a failed acls section carries no rows.
func TestAnACLRowCoreCannotReadRefusesTheDocument(t *testing.T) {
	for doc, want := range map[string]string{
		`{"version":1,"dns":{"acls":{"state":"loaded","rows":[{"netblock":"192.0.2.0/24","action":"allow_snoop"}]}}}`: `unknown action "allow_snoop"`,
		`{"version":1,"dns":{"acls":{"state":"loaded","rows":[{"netblock":"192.0.2.1","action":"deny"}]}}}`:           "the platform document",
		`{"version":1,"dns":{"acls":{"state":"loaded","rows":[{"netblock":"","action":"deny"}]}}}`:                    "a row without a netblock",
	} {
		if _, err := Decode([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Decode(%s) = %v, want an error naming %q", doc, err, want)
		}
	}
	d, err := Decode([]byte(`{"version":1,"dns":{"acls":{"state":"loaded","rows":[{"netblock":"2001:db8::/32","action":"refuse"}]}}}`))
	if err != nil || len(d.DNS.ACLs.Rows) != 1 || d.DNS.ACLs.Rows[0].Netblock.String() != "2001:db8::/32" || d.DNS.ACLs.Rows[0].Action != Refuse {
		t.Errorf("a loaded acls section = %+v, %v; want its row", d.DNS.ACLs, err)
	}
	d, err = Decode([]byte(`{"version":1,"dns":{"acls":{"state":"failed","reason":"x","rows":[{"netblock":"0.0.0.0/0","action":"allow"}]}}}`))
	if err != nil || d.DNS.ACLs.Rows != nil || d.DNS.ACLs.State != Failed {
		t.Errorf("a failed acls section = %+v, %v; want the failure without its rows", d.DNS.ACLs, err)
	}
}

// A section left out reads as absent, and absent acls allow every client: an acls section that carries rows but no state (a
// hand-written dns_platform.json that forgot it) is refused rather than read as allowing everyone.
func TestACLRowsWithoutAStateRefuseTheDocument(t *testing.T) {
	doc := `{"version":1,"dns":{"acls":{"rows":[{"netblock":"192.0.2.0/24","action":"deny"}]}}}`
	if _, err := Decode([]byte(doc)); err == nil || !strings.Contains(err.Error(), "acls section has rows but no state") {
		t.Errorf("Decode(%s) = %v, want an error naming the missing state", doc, err)
	}
}

// Scenario (#6569): a document that names open listeners has to say that its acls count, and each has to be an address that a client can
// ask: a wildcard or an empty one would open listeners it does not name.
func TestAnOpenListenerCoreCannotUseRefusesTheDocument(t *testing.T) {
	for acls, want := range map[string]string{
		`{"openListeners":["192.0.2.1"]}`:                                          "acls section has rows but no state",
		`{"state":"absent","openListeners":["192.0.2.1"]}`:                         "acls section has rows but is absent",
		`{"state":"absent","rows":[{"netblock":"192.0.2.0/24","action":"allow"}]}`: "acls section has rows but is absent",
		`{"state":"loaded","openListeners":["0.0.0.0"]}`:                           "open listener",
		`{"state":"loaded","openListeners":["::"]}`:                                "open listener",
		`{"state":"loaded","openListeners":["::ffff:0.0.0.0"]}`:                    "open listener",
		`{"state":"loaded","openListeners":[""]}`:                                  "open listener",
		`{"state":"loaded","openListeners":["192.0.2.1", "::1%lo"]}`:               "open listener",
	} {
		if _, err := Decode([]byte(`{"version":1,"dns":{"acls":` + acls + `}}`)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("acls %s: %v, want an error with %q", acls, err, want)
		}
	}
}
