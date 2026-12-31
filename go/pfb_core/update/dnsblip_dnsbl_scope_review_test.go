package update

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Scenario: a dnsbl Update leaves alone the set of a user's IP group named DNSBLIP
// GIVEN DNSBLIP's action Disabled and a user IP group named DNSBLIP, whose set an Update of scope both published as
// ip-set/DNSBLIP/ipv4
// WHEN a manual Update of scope dnsbl runs
// THEN ip-set/DNSBLIP/ipv4 stays published at its generation and is not listed as removed: the group owns it, not DNSBLIP.
func TestADNSBLUpdateKeepsAUserGroupsSetNamedDNSBLIP(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/dnsbl"]["dnsblIpAction"] = "Disabled"
	touch(t, filepath.Join(fx.src, "C.txt"), "93.184.218.1\n")
	feed := map[string]any{"header": "C", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "C.txt")}
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "DNSBLIP",
		"action": "Deny_Inbound", "listClass": "deny", "updateFrequency": "01hour", "feeds": []any{feed}})
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	before, runs := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"), fx.applyRuns(t)

	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	if got, scope := fx.applyRuns(t), fx.request(t)["scope"]; got != runs+1 || scope != "dnsbl" {
		t.Fatalf("apply runs %d, request scope %v, want %d and dnsbl: the dnsbl Update's own request", got, scope, runs+1)
	}
	after, err := fx.storeOf().Get("ip-set/DNSBLIP/ipv4", nil)
	if err != nil || after.Generation != before.Generation {
		t.Errorf("ip-set/DNSBLIP/ipv4 = generation %d (%v), want the group's set kept at %d", after.Generation, err, before.Generation)
	}
	if removed := jsonText(t, fx.request(t)["removed"]); removed != "null" && removed != "[]" {
		t.Errorf("the dnsbl Update's request removes %s, want nothing: the user's group owns its set", removed)
	}
}

// Scenario: a dnsbl apply's record keeps what the other applies were requested
// GIVEN an Update of scope both that removed ip-set/Abuse/ipv4 (its group Disabled), which updater.json records as requested
// WHEN the DNSBL feed changes and a manual Update of scope dnsbl publishes and applies DNSBLIP's set
// THEN updater.json records DNSBLIP's new generation and still records the removal of ip-set/Abuse/ipv4.
func TestADNSBLApplyKeepsTheOtherAppliesRecords(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["action"] = "Disabled"
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if got := fx.record().RequestedRemoved; !slices.Contains(got, "ip-set/Abuse/ipv4") {
		t.Fatalf("before: requestedRemoved = %q, want ip-set/Abuse/ipv4", got)
	}
	before := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4")
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.2.9\n")

	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "both"}); err != nil {
		t.Fatal(err)
	}
	after := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4")
	if after.Generation <= before.Generation {
		t.Fatalf("ip-set/DNSBLIP/ipv4 stayed at %d, want the changed feed published", after.Generation)
	}
	st := fx.record()
	if st.Requested["ip-set/DNSBLIP/ipv4"] != after.Generation {
		t.Errorf("requested ip-set/DNSBLIP/ipv4 = %d, want %d", st.Requested["ip-set/DNSBLIP/ipv4"], after.Generation)
	}
	if !slices.Contains(st.RequestedRemoved, "ip-set/Abuse/ipv4") {
		t.Errorf("requestedRemoved = %q, want ip-set/Abuse/ipv4 kept: the dnsbl apply did not touch it", st.RequestedRemoved)
	}
}

// continentGroups is the GeoIP projection holding each continent once, pfB_NAmerica alone on (deny, the country US).
func continentGroups() []any {
	var groups []any
	for _, c := range continents {
		g := map[string]any{"name": c, "action": "Disabled", "listClass": "none", "countriesV4": []any{}, "countriesV6": []any{}}
		if c == "pfB_NAmerica" {
			g["action"], g["listClass"], g["countriesV4"] = "Deny_Inbound", "deny", []any{map[string]any{"code": "US"}}
		}
		groups = append(groups, g)
	}
	return groups
}

// dnsblUpdate is a forced manual Update of scope dnsbl: it downloads and parses the DNSBL feeds again.
func dnsblUpdate() Request { return Request{Trigger: "manual", Scope: "dnsbl", Force: "both"} }

// Scenario: a dnsbl Update keeps in DNSBLIP's set an address an IP group holds too
// GIVEN deduplication on, and the address 151.101.1.7 in the IP group Abuse's feed and in the DNSBL feed, built by an Update
// of scope both, which gives it to Abuse
// WHEN the DNSBL feed changes and a dnsbl Update runs
// THEN ip-set/DNSBLIP/ipv4 holds both of the DNSBL feed's addresses: a dnsbl Update applies no IP group's set, so DNSBLIP's
// coverage does not rest on one.
func TestADNSBLUpdateKeepsInDNSBLIPAnAddressAnIPGroupHolds(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n151.101.1.7\n")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); len(members) != 0 && !slices.Equal(members, []string{"127.1.7.7"}) {
		t.Fatalf("before: ip-set/DNSBLIP/ipv4 = %q, want Abuse to own 151.101.1.7", members)
	}
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.1.7\n151.101.2.9\n")

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.1.7", "151.101.2.9"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7 151.101.2.9]", members)
	}
	if b, err := os.ReadFile(filepath.Join(fx.db, "deny", "DNSBLIP_v4.txt")); err != nil || !slices.Equal(slices.Sorted(slices.Values(strings.Fields(string(b)))), []string{"151.101.1.7", "151.101.2.9"}) {
		t.Errorf("deny/DNSBLIP_v4.txt = %q (%v), want the set's two addresses", b, err)
	}
}

// Scenario: a dnsbl Update puts no IP group's row in DNSBLIP's set
// GIVEN deduplication off and an Update of scope both, after which the IP sets' pipeline state (ipsets.state) is lost
// WHEN the DNSBL feed changes and a dnsbl Update runs
// THEN ip-set/DNSBLIP/ipv4 holds the DNSBL feed's address alone: none of Abuse's rows reaches it.
func TestADNSBLUpdatePutsNoIPGroupsRowInDNSBLIP(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/ip"] = map[string]any{}
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	states, err := filepath.Glob(filepath.Join(fx.root, "*", ipStateName))
	if err != nil || len(states) != 1 {
		t.Fatalf("ipsets.state = %q (%v), want one", states, err)
	}
	if err := os.Remove(states[0]); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.2.9\n")

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.2.9"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.2.9]: an IP group's row went into DNSBLIP", members)
	}
}

// Scenario: a dnsbl Update builds no continent and keeps in DNSBLIP's set an address a continent holds too
// GIVEN the continent pfB_NAmerica (deny) built from the country list US_v4 holding 151.101.1.7, which the DNSBL feed holds too
// WHEN the country list changes and a dnsbl Update runs
// THEN ip-set/DNSBLIP/ipv4 holds both of the DNSBL feed's addresses, and the continent's list and baseline are as the
// Update of scope both left them.
func TestADNSBLUpdateBuildsNoContinent(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	cc := filepath.Join(fx.geoip, "cc")
	mkdirs(t, cc)
	touch(t, filepath.Join(cc, ".geoip_isos"), "US\n")
	touch(t, filepath.Join(cc, "US_v4.txt"), "151.101.1.7\n")
	fx.settings["feeds/geoip"] = map[string]any{"groups": continentGroups()}
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	list, orig := filepath.Join(fx.db, "deny", "pfB_NAmerica_v4.txt"), fx.file("original", "pfB_NAmerica_v4.orig")
	for _, p := range []string{list, orig} {
		if b, err := os.ReadFile(p); err != nil || string(b) != "151.101.1.7\n" {
			t.Fatalf("before: %s = %q (%v), want the continent built from US_v4", p, b, err)
		}
	}
	touch(t, filepath.Join(cc, "US_v4.txt"), "151.101.1.7\n151.101.3.3\n")
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.1.7\n151.101.2.9\n")

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.1.7", "151.101.2.9"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7 151.101.2.9]", members)
	}
	for _, p := range []string{list, orig} {
		if b, _ := os.ReadFile(p); string(b) != "151.101.1.7\n" {
			t.Errorf("%s = %q, want it as the Update of scope both left it: a dnsbl Update builds no continent", p, b)
		}
	}
}

// Scenario: a dnsbl Update's recompute moves no DNSBL address into an IP group's list
// GIVEN pMax on with a limit of 2, Abuse's feed holding 151.101.1.1 and the DNSBL feed 151.101.1.7, built by an Update of scope
// both
// WHEN the DNSBL feed adds 151.101.1.8, which would put three rows in 151.101.1.0/24 and the /24 in Abuse's list, and a dnsbl
// Update runs, which publishes no Abuse set
// THEN ip-set/DNSBLIP/ipv4 holds both of the DNSBL feed's addresses.
func TestADNSBLUpdateMovesNoDNSBLAddressIntoAnIPGroup(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "pMax": true, "pMaxLimit": 2}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n151.101.1.1\n")
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.1.7"}) {
		t.Fatalf("before: ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7]", members)
	}
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.1.7\n151.101.1.8\n")

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.1.7", "151.101.1.8"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7 151.101.1.8]: no other set this Update applies holds them", members)
	}
}

// Scenario: a dnsbl Update writes, prunes and saves nothing of the IP side
// GIVEN pMax on with a limit of 2 and the IP group Abuse's feeds A and B built by an Update of scope both, A holding 151.101.1.1
// and the DNSBL feed 151.101.1.7
// WHEN feed B is disabled and the DNSBL feed adds 151.101.1.8, which the recompute moves into Abuse's list, and a dnsbl Update
// runs
// THEN every IP list, original and the pipeline's ipsets.state are as the Update of scope both left them, B's list included,
// and the geo-catalog stays at its generation though the catalog changed.
func TestADNSBLUpdateWritesNothingOfTheIPSide(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "pMax": true, "pMaxLimit": 2,
		"aggregates": []any{map[string]any{"class": "deny"}}}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n151.101.1.1\n")
	mkdirs(t, filepath.Join(fx.geoip, "cc"))
	touch(t, filepath.Join(fx.geoip, "cc", ".geo_catalog"), `{"kind":"page","name":"Top"}`+"\n")
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	before, catalog := ipSide(t, fx), generation(t, fx.storeOf(), "geo-catalog")
	if len(before) < 3 {
		t.Fatalf("before: the IP side holds %q, want Abuse's lists and ipsets.state", slices.Sorted(maps.Keys(before)))
	}
	fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[1].(map[string]any)["state"] = "disabled"
	fx.reply(t)
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.1.7\n151.101.1.8\n")
	touch(t, filepath.Join(fx.geoip, "cc", ".geo_catalog"), `{"kind":"page","name":"Other"}`+"\n")

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if after := ipSide(t, fx); !maps.Equal(after, before) {
		t.Errorf("the IP side changed:\n%q\nwant\n%q", after, before)
	}
	if after := generation(t, fx.storeOf(), "geo-catalog"); after.Generation != catalog.Generation {
		t.Errorf("geo-catalog moved from %d to %d", catalog.Generation, after.Generation)
	}
	if _, err := fx.storeOf().Get("ip-aggregate/deny/ipv4", nil); err != nil {
		t.Errorf("ip-aggregate/deny/ipv4: %v, want it kept: a dnsbl Update builds no aggregate and removes none", err)
	}
}

// Scenario: an IP feed's list no dnsbl Update can read does not hold DNSBLIP's set back
// GIVEN an Update of scope both, after which the parsed list of the IP feed A cannot be read (a folder stands in its place)
// WHEN the DNSBL feed changes and a manual Update of scope dnsbl runs
// THEN it publishes DNSBLIP's new set: it reads no IP feed's list.
func TestADNSBLUpdateReadsNoIPFeedsList(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	before := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4")
	list := fx.file("original", "A_v4.parsed.ip")
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, list)
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.2.9\n")

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if after := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); after.Generation <= before.Generation {
		t.Errorf("ip-set/DNSBLIP/ipv4 stayed at %d, want the changed feed published", after.Generation)
	}
}

// Scenario: a dnsbl Update leaves no hole where pMax collapsed an IP group's addresses
// GIVEN dMax and pMax on with a limit of 2, the IP group Abuse's feed Spam holding 151.101.1.1 and .2 and the DNSBL feed
// 151.101.1.7, built by an Update of scope both
// WHEN a dnsbl Update runs, which publishes DNSBLIP's own addresses alone
// THEN ip-set/Abuse/ipv4 holds 151.101.1.0/24, though DNSBLIP_v4 comes before Spam_v4 in byte order: no IP group's coverage
// rests on DNSBLIP's set. The lists' digest follows DNSBLIP's new list.
func TestADNSBLUpdateLeavesNoHoleWherePMaxCollapsedAnIPGroup(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": 2, "pMax": true, "pMaxLimit": 2}
	fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[0].(map[string]any)["header"] = "Spam"
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n151.101.1.1\n151.101.1.2\n")
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	digestBefore, err := os.ReadFile(filepath.Join(fx.db, ListsDigestFile))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.1.7"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7]", members)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(members, "151.101.1.0/24") {
		t.Errorf("ip-set/Abuse/ipv4 = %q, want 151.101.1.0/24 in it: its addresses are in no set", members)
	}
	if b, err := os.ReadFile(filepath.Join(fx.db, ListsDigestFile)); err != nil || string(b) == string(digestBefore) {
		t.Errorf("%s = %q (%v), want it to follow the changed deny/DNSBLIP_v4.txt", ListsDigestFile, b, err)
	}
}

// baseIPState is the ipsets.state the package before #4564 saved for the fixture of
// TestAnUpgradeMovesPMaxsCollapsedRowOffDNSBLIP: its pMax gave 151.101.1.0/24 to DNSBLIP_v4, first in byte order.
const baseIPState = `{"order":["Spam_v4","B_v4","DNSBLIP_v4","DNSBLIP_v6"],"inputs":{` +
	`"B_v4":"2a33c383651d3e13780372d043fd0acb51a33830ecc265ed471f4adeb9de8534",` +
	`"DNSBLIP_v4":"2739aad3f930ce51fcfe97b5b882afd5c00f75a72673e6d342b465760b6ea6ad",` +
	`"DNSBLIP_v6":"a67008cedba1c1a4a7a82a1d19857ac27be95bcdbf796be1f0a569227cdf7065",` +
	`"Spam_v4":"41cab5f130efef57fafaaffa334fd83cdb4c0ff501a0ed52ef3031e4355afd10"},` +
	`"policy":"ac950bbf611f8765f9e5d5220e91866fb68903be88676d5109862908acf2f578",` +
	`"snap":{"B_v4":"93.184.217.1\n","DNSBLIP_v4":"151.101.1.7\n","DNSBLIP_v6":"","Spam_v4":"93.184.216.1\n151.101.1.1\n151.101.1.2\n"},` +
	`"deny":{"B_v4":"93.184.217.1\n","DNSBLIP_v4":"151.101.1.0/24\n","DNSBLIP_v6":"","Spam_v4":"93.184.216.1\n"},` +
	`"master":["B_v4 93.184.217.1","DNSBLIP_v4 151.101.1.0/24","Spam_v4 93.184.216.1"]}`

// Scenario: the first Update of scope both after an upgrade takes a collapsed /24 off DNSBLIP
// GIVEN the ipsets.state the package before #4564 saved, whose pMax collapsed addresses of the IP group Abuse's feed Spam into
// DNSBLIP's 151.101.1.0/24
// WHEN an Update of scope both runs with no feed, order or policy changed, then one of scope dnsbl
// THEN ip-set/Abuse/ipv4 holds 151.101.1.0/24: its coverage does not rest on the set the dnsbl Update rebuilds.
func TestAnUpgradeMovesPMaxsCollapsedRowOffDNSBLIP(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": 2, "pMax": true, "pMaxLimit": 2}
	fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[0].(map[string]any)["header"] = "Spam"
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n151.101.1.1\n151.101.1.2\n")
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.state, ipStateName), baseIPState)

	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(members, "151.101.1.0/24") {
		t.Errorf("ip-set/Abuse/ipv4 = %q, want 151.101.1.0/24 in it: 151.101.1.1 and .2 are in no set", members)
	}
}

// Scenario: a dnsbl Update reports that DNSBLIP takes the id of a stored IP group named DNSBLIP
// GIVEN DNSBLIP's action Disabled and a stored IP group named DNSBLIP, published as ip-set/DNSBLIP/ipv4
// WHEN DNSBLIP's action is turned on and a dnsbl Update runs
// THEN the id holds DNSBLIP's addresses, as after an Update of scope both, and the request carries set_id_taken for it.
func TestADNSBLUpdateReportsThatDNSBLIPTakesAStoredGroupsID(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/dnsbl"]["dnsblIpAction"] = "Disabled"
	touch(t, filepath.Join(fx.src, "C.txt"), "93.184.218.1\n")
	feed := map[string]any{"header": "C", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "C.txt")}
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "DNSBLIP",
		"action": "Deny_Inbound", "listClass": "deny", "updateFrequency": "01hour", "feeds": []any{feed}})
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"93.184.218.1"}) {
		t.Fatalf("before: ip-set/DNSBLIP/ipv4 = %q, want the stored group's [93.184.218.1]", members)
	}
	fx.settings["policy/dnsbl"]["dnsblIpAction"] = "Deny_Both"
	fx.reply(t)

	if _, err := fx.run(t, dnsblUpdate()); err != nil {
		t.Fatal(err)
	}
	if members := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(members, []string{"151.101.1.7"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want DNSBLIP's [151.101.1.7]", members)
	}
	if issues := jsonText(t, fx.request(t)["issues"]); !strings.Contains(issues, `"code":"set_id_taken"`) || !strings.Contains(issues, `"resource":"ip-set/DNSBLIP/ipv4"`) {
		t.Errorf("the request's issues = %s, want set_id_taken for ip-set/DNSBLIP/ipv4", issues)
	}
}

// ipSide is the text of every file of the IP lists' folders and originals but DNSBLIP's, and of ipsets.state, by path.
func ipSide(t *testing.T, fx *loopFixture) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(fx.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.Contains(d.Name(), "DNSBLIP") {
			return err
		}
		dir := filepath.Base(filepath.Dir(p))
		if d.Name() == ipStateName || filepath.Dir(filepath.Dir(p)) == fx.db && slices.Contains([]string{"deny", "permit", "match", "native", "original"}, dir) {
			b, err := os.ReadFile(p)
			files[p] = string(b)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
