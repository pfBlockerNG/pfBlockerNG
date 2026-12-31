package update

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// Issue #4564 (owner, 2026-12-11): an Update of scope dnsbl also publishes and applies the DNSBLIP sets, and only those, from
// the lists its DNSBL build just wrote.

var dnsblipIDs = []string{"ip-set/DNSBLIP/ipv4", "ip-set/DNSBLIP/ipv6"}

// Scenario: the first Update of a box is a DNSBL-only one
// GIVEN DNSBLIP's action Deny_Inbound and a DNSBL feed that holds the address 151.101.1.7
// WHEN a manual Update of scope dnsbl runs, and no Update of scope ip or both ran before it
// THEN ip-set/DNSBLIP/ipv4 is published with that address and ip-set/DNSBLIP/ipv6 empty, as an Update of scope both
// publishes them; the apply's request lists those two alone, with their action and direction, and the IP group Abuse and
// the aggregates are neither published nor requested.
func TestADNSBLUpdatePublishesAndAppliesTheDNSBLIPSetsAlone(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "deny"}}
	fx.reply(t)

	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(got, []string{"151.101.1.7"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7]: the address the DNSBL build just collected", got)
	}
	req := fx.request(t)
	if got := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv6"); len(got) != 0 {
		t.Errorf("ip-set/DNSBLIP/ipv6 = %q, want it empty: the DNSBL feed holds no IPv6 address", got)
	}
	if ids := requestIDs(req); !slices.Equal(ids, dnsblipIDs) {
		t.Errorf("the dnsbl Update's request lists %q, want %q alone", ids, dnsblipIDs)
	}
	list, _ := req["resources"].([]any)
	for _, r := range list {
		if r := r.(map[string]any); r["action"] != "deny" || jsonText(t, r["direction"]) != `["ingress"]` {
			t.Errorf("request resource %v, want action deny and direction [ingress] (Deny_Inbound)", r)
		}
	}
	for _, id := range []string{"ip-set/Abuse/ipv4", "ip-aggregate/deny/ipv4"} {
		if _, err := fx.storeOf().Get(id, nil); !errors.Is(err, resources.ErrNotFound) {
			t.Errorf("%s: %v, want not found: a dnsbl Update publishes DNSBLIP's sets alone", id, err)
		}
	}
}

// Scenario: the Exempt groups open DNSBLIP in a DNSBL-only Update as in every one
// GIVEN an IPv4 Exempt group with a Custom Source of 151.101.1.0/24, which no Update parsed yet, and a DNSBL feed holding 151.101.1.7 and 151.101.2.9
// WHEN a manual Update of scope dnsbl runs
// THEN ip-set/DNSBLIP/ipv4 holds 151.101.2.9 alone: the exempt address is left out, as an Update of scope both leaves
// it out.
func TestADNSBLUpdateOpensTheDNSBLIPSetForTheExemptGroups(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.1.7\n151.101.2.9\n")
	fx.exempt("feeds/ipv4", "151.101.1.0/24")
	fx.reply(t)

	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(got, []string{"151.101.2.9"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.2.9]: 151.101.1.7 is exempt", got)
	}
}

// Scenario: an address that is added to an Exempt group, as "+" of Alerts does, counts in the next Update, whatever its scope
// GIVEN an Update of scope both with an Exempt group of 151.101.1.7
// WHEN the Custom Source has 151.101.2.9 instead and a manual Update of scope dnsbl runs
// THEN ip-set/DNSBLIP/ipv4 holds 151.101.1.7 alone.
func TestADNSBLUpdateReadsTheExemptAddressesFromTheSettings(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.1.7\n151.101.2.9\n")
	fx.exempt("feeds/ipv4", "151.101.1.7")
	fx.reply(t)
	for _, scope := range []string{"both", "dnsbl"} {
		if _, err := fx.run(t, Request{Trigger: "manual", Scope: scope, Force: "none"}); err != nil {
			t.Fatal(err)
		}
		groups := rows(fx.settings["feeds/ipv4"]["groups"])
		groups[len(groups)-1]["customList"] = "151.101.2.9 # office"
		fx.reply(t)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); !slices.Equal(got, []string{"151.101.1.7"}) {
		t.Errorf("ip-set/DNSBLIP/ipv4 = %q, want [151.101.1.7]: 151.101.2.9 is exempt now", got)
	}
}

// Scenario: a DNSBL-only Update withdraws DNSBLIP's set once DNSBLIP is off
// GIVEN an Update of scope both that published ip-set/DNSBLIP/ipv4 and ip-set/Abuse/ipv4
// WHEN DNSBLIP's action becomes Disabled and a manual Update of scope dnsbl runs
// THEN DNSBLIP's sets are removed and the request lists those removals alone; ip-set/Abuse/ipv4 keeps its generation.
func TestADNSBLUpdateRemovesTheDNSBLIPSetsOnceDNSBLIPIsOff(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.storeOf().Get("ip-set/DNSBLIP/ipv4", nil); err != nil {
		t.Fatalf("before: ip-set/DNSBLIP/ipv4: %v, want it published by the Update of scope both", err)
	}
	abuse := generation(t, fx.storeOf(), "ip-set/Abuse/ipv4")
	fx.settings["policy/dnsbl"]["dnsblIpAction"] = "Disabled"
	fx.reply(t)

	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range dnsblipIDs {
		if _, err := fx.storeOf().Get(id, nil); !errors.Is(err, resources.ErrNotFound) {
			t.Errorf("%s: %v, want it removed", id, err)
		}
	}
	req := fx.request(t)
	if ids, removed := requestIDs(req), jsonText(t, req["removed"]); len(ids) != 0 || removed != `["ip-set/DNSBLIP/ipv4","ip-set/DNSBLIP/ipv6"]` {
		t.Errorf("request resources %q removed %s, want none and DNSBLIP's two sets", ids, removed)
	}
	if after := generation(t, fx.storeOf(), "ip-set/Abuse/ipv4"); after.Generation != abuse.Generation {
		t.Errorf("a dnsbl Update moved ip-set/Abuse/ipv4 from %d to %d", abuse.Generation, after.Generation)
	}
	if got := fx.record().RequestedRemoved; !slices.Equal(got, dnsblipIDs) {
		t.Errorf("requestedRemoved = %q, want %q: the removals the dnsbl apply took", got, dnsblipIDs)
	}
	if _, err := os.Stat(filepath.Join(fx.db, "deny", "DNSBLIP_v4.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("deny/DNSBLIP_v4.txt: %v, want it pruned", err)
	}
}

// Scenario: what a DNSBL-only apply took is recorded beside what the IP side's apply took
// GIVEN an Update of scope both, then a DNSBL feed change that a manual Update of scope dnsbl publishes and applies
// WHEN a scheduled Update with nothing due runs
// THEN the apply does not run: the store holds no generation that an apply did not take, of DNSBLIP or of the IP groups.
func TestADNSBLApplyIsRecordedBesideTheIPSidesRecords(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	first := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4")
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n151.101.2.9\n")
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "both"}); err != nil {
		t.Fatal(err)
	}
	if ids := requestIDs(fx.request(t)); !slices.Equal(ids, dnsblipIDs) {
		t.Fatalf("before: the dnsbl Update's request lists %q, want %q", ids, dnsblipIDs)
	}
	if after := generation(t, fx.storeOf(), "ip-set/DNSBLIP/ipv4"); after.Generation <= first.Generation {
		t.Fatalf("before: ip-set/DNSBLIP/ipv4 stayed at %d, want the changed feed published", after.Generation)
	}
	runs := fx.applyRuns(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if got := fx.applyRuns(t); got != runs {
		t.Errorf("apply runs %d, want %d: every generation the store holds was taken by an apply", got, runs)
	}
}
