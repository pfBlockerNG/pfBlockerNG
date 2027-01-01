package main

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// GIVEN an address of a Deny list that a Permit list holds too WHEN the settings name the Permit alias as one that lets in every connection
// THEN HAProxy is told that the address is not blocked, also when it asks for one Deny alias alone; any other Permit alias lifts nothing (#6786).
func TestAPermitAliasThatIsNotLimitedLiftsTheBlockOfTheDenyLists(t *testing.T) {
	db := spoaListFiles(t, map[string]string{
		"deny/Bad.Feed_v4.txt":        "198.51.100.0/24\n",
		"deny/Bad.Feed_v6.txt":        "2001:db8::/32\n",
		"permit/Partners.Feed_v4.txt": "198.51.100.7\n",
		"permit/pfB_Europe_v6.txt":    "2001:db8:1::/48\n",
		"permit/Ssh.Feed_v4.txt":      "198.51.100.8\n",
	})
	values := spoaWith("")
	values["spoa"]["unlimitedPermits"] = "pfB_Partners_v4,pfB_Europe_v6"
	eng, _, _ := spoaOver(t, db, &csBackend{values: values})
	eng.Reload()
	for ip, want := range map[string]string{
		"198.51.100.7":  "",
		"2001:db8:1::5": "",
		"198.51.100.8":  "pfB_Bad_v4", // of a Permit group that is limited
		"198.51.100.9":  "pfB_Bad_v4",
		"2001:db8:2::5": "pfB_Bad_v6",
	} {
		if got := spoaBlock(t, eng, ip, ""); got != want {
			t.Errorf("%s is blocked by %q, want %q", ip, got, want)
		}
	}
	acts, _, _ := eng.Handle(context.Background(), []spoa.Message{{Name: "pfb-check", Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("198.51.100.7"))}}}})
	if _, set := actionVars(acts)["blocked"]; !set {
		t.Error("txn.pfb.blocked is not set for a permitted address")
	}
	if got := spoaBlock(t, eng, "198.51.100.7", "pfB_Bad_v4"); got != "" {
		t.Errorf("198.51.100.7, asked for one alias, is blocked by %q, want it let in", got)
	}
}

// GIVEN an address of a Permit alias that is not limited WHEN the platform says that Permit rules come before CrowdSec's THEN CrowdSec is told to
// leave its decisions for the address out; it is not told so otherwise, nor for another address (#6786).
func TestAPermitAliasGoesBeforeCrowdSecWhereThePlatformSaysSo(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"permit/Partners.Feed_v4.txt": "198.51.100.7\n"})
	for _, before := range []bool{false, true} {
		values := spoaWith("")
		values["spoa"]["unlimitedPermits"] = "pfB_Partners_v4"
		values["spoa"]["permitBeforeCrowdsec"] = before
		eng, _, _ := spoaOver(t, db, &csBackend{values: values})
		told := map[string]bool{}
		eng.crowdSec = func(_ context.Context, ip netip.Addr, _ spoa.Message, _, permitted bool) ([]spoa.Action, bool) {
			told[ip.String()] = permitted
			return nil, false
		}
		eng.Reload()
		spoaBlock(t, eng, "198.51.100.7", "")
		spoaBlock(t, eng, "198.51.100.8", "")
		if told["198.51.100.7"] != before || told["198.51.100.8"] {
			t.Errorf("permitBeforeCrowdsec %t: CrowdSec is told %v, want %t for the Permit alias's address alone", before, told, before)
		}
	}
}

// GIVEN Permit aliases that go before CrowdSec WHEN the settings have the lists off THEN no list is read, and CrowdSec's decisions stand (#6786).
func TestThePermitAliasesLiftNothingWhileTheListsAreOff(t *testing.T) {
	values := spoaWith("")
	db := spoaListFiles(t, map[string]string{"permit/Partners.Feed_v4.txt": "198.51.100.7\n"})
	values["spoa"]["unlimitedPermits"], values["spoa"]["permitBeforeCrowdsec"] = "pfB_Partners_v4", true
	b := &csBackend{values: values}
	eng, _, changed := spoaOver(t, db, b)
	told := false
	eng.crowdSec = func(_ context.Context, _ netip.Addr, _ spoa.Message, _, permitted bool) ([]spoa.Action, bool) {
		told = permitted
		return nil, false
	}
	eng.Reload()
	if spoaBlock(t, eng, "198.51.100.7", ""); !told {
		t.Error("the lists are on: CrowdSec is not told of the Permit alias")
	}
	values["spoa"]["enabled"] = false
	changed()
	eng.Reload()
	if spoaBlock(t, eng, "198.51.100.7", ""); told {
		t.Error("the lists are off: CrowdSec is told that a Permit alias has the address")
	}
}
