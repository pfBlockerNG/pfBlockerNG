package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// permitSets has eng read the unlocks and the sets of a store that the firewall was given sets of, by id.
func permitSets(t *testing.T, eng *spoaEngine, sets map[string][]string) (store *resources.Store, dir string) {
	t.Helper()
	dir = t.TempDir()
	store = resources.Open(dir)
	for id, rows := range sets {
		applySet(t, store, id, "permit", rows)
	}
	eng.holes = newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	return store, dir
}

func applySet(t *testing.T, store *resources.Store, id, class string, rows []string) {
	t.Helper()
	g, err := store.Publish(id, rows, map[string]any{"action": class, "listClass": class})
	if err == nil {
		err = store.Applied(id, g)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// GIVEN an address of a Deny list that a Permit list holds too WHEN the settings name the Permit alias as one that lets in every connection
// THEN HAProxy is told that the address is not blocked, also when it asks for one Deny alias alone; any other Permit alias lifts nothing (#6786).
func TestAPermitAliasThatIsNotLimitedLiftsTheBlockOfTheDenyLists(t *testing.T) {
	db := spoaListFiles(t, map[string]string{
		"deny/Bad.Feed_v4.txt": "198.51.100.0/24\n",
		"deny/Bad.Feed_v6.txt": "2001:db8::/32\n",
	})
	values := spoaWith("")
	values["spoa"]["unlimitedPermits"] = "pfB_Partners_v4,pfB_Europe_v6"
	eng, _, _ := spoaOver(t, db, &csBackend{values: values})
	permitSets(t, eng, map[string][]string{"ip-set/Partners/ipv4": {"198.51.100.7"}, "ip-set/Europe/ipv6": {"2001:db8:1::/48"}, "ip-set/Ssh/ipv4": {"198.51.100.8"}})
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
	db := t.TempDir()
	for _, before := range []bool{false, true} {
		values := spoaWith("")
		values["spoa"]["unlimitedPermits"] = "pfB_Partners_v4"
		values["spoa"]["permitBeforeCrowdsec"] = before
		eng, _, _ := spoaOver(t, db, &csBackend{values: values})
		permitSets(t, eng, map[string][]string{"ip-set/Partners/ipv4": {"198.51.100.7"}})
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
	db := t.TempDir()
	values["spoa"]["unlimitedPermits"], values["spoa"]["permitBeforeCrowdsec"] = "pfB_Partners_v4", true
	b := &csBackend{values: values}
	eng, _, changed := spoaOver(t, db, b)
	permitSets(t, eng, map[string][]string{"ip-set/Partners/ipv4": {"198.51.100.7"}})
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

// GIVEN a Deny list, and a Permit alias that the settings name WHEN its table does not hold what Core built: the firewall could not load the new set, was
// given none yet, or the set is no Permit one or cannot be read THEN only what the table holds lifts a block, and the Deny lists are served (#6786).
func TestAPermitAliasLiftsWhatTheFirewallHasOfItAlone(t *testing.T) {
	db := spoaListFiles(t, map[string]string{"deny/Bad.Feed_v4.txt": "198.51.100.0/24\n", "permit/Partners.Feed_v4.txt": "198.51.100.5\n"})
	values := spoaWith("")
	values["spoa"]["unlimitedPermits"] = "pfB_Partners_v4,pfB_New_v4,pfB_Bad_v4,pfB_Broken_v4,pfB_Gone_v4,nonsense"
	eng, _, _ := spoaOver(t, db, &csBackend{values: values})
	store, dir := permitSets(t, eng, map[string][]string{"ip-set/Partners/ipv4": {"198.51.100.1"}, "ip-set/Broken/ipv4": {"198.51.100.4"}})
	for id, row := range map[string]string{"ip-set/Partners/ipv4": "198.51.100.2", "ip-set/New/ipv4": "198.51.100.3"} {
		if _, err := store.Publish(id, []string{row}, map[string]any{"action": "permit", "listClass": "permit"}); err != nil {
			t.Fatal(err)
		}
	}
	applySet(t, store, "ip-set/Bad/ipv4", "deny", []string{"198.51.100.0/24"})
	bodies, err := filepath.Glob(filepath.Join(dir, "*Broken*.body"))
	if err != nil || len(bodies) == 0 {
		t.Fatalf("the bodies of Broken = %q, %v", bodies, err)
	}
	for _, b := range bodies {
		if err := os.Remove(b); err != nil {
			t.Fatal(err)
		}
	}
	eng.Reload()
	for ip, want := range map[string]string{"198.51.100.1": "", "198.51.100.2": "pfB_Bad_v4", "198.51.100.3": "pfB_Bad_v4", "198.51.100.4": "pfB_Bad_v4",
		"198.51.100.5": "pfB_Bad_v4"} {
		if got := spoaBlock(t, eng, ip, ""); got != want {
			t.Errorf("%s is blocked by %q, want %q", ip, got, want)
		}
	}
}
