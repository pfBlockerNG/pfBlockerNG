package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// De-Duplication and a table the firewall refused (issue #5214): an address stays out of a Deny list only for a table that loaded.

// refusalBox is a box with three Deny groups that share addresses, DNSBLIP, and what its firewall holds.
type refusalBox struct {
	*loopFixture
	firewall map[string][]string // resource id: the entries of its table
	stage    string              // the stage at which a table fails
}

// The groups in config order, each with one feed of its name. 151.101.1.7 is DNSBLIP's address too.
var refusalFeeds = map[string][]string{
	"First":  {"93.184.216.1", "93.184.216.2", "93.184.216.3", "151.101.1.7"},
	"Second": {"93.184.216.1", "93.184.216.2", "93.184.217.1"},
	"Third":  {"93.184.216.1", "93.184.216.3", "93.184.217.1", "93.184.218.1"},
}

func newRefusalBox(t *testing.T) *refusalBox {
	t.Helper()
	fx := &refusalBox{newLoopFixture(t), map[string][]string{}, "apply"}
	var groups []any
	for _, name := range []string{"First", "Second", "Third"} {
		fx.feed(t, name, refusalFeeds[name]...)
		g := group(name, "Deny_Inbound", "deny", name)
		g["updateFrequency"] = "01hour"
		f := g["feeds"].([]any)[0].(map[string]any)
		f["format"], f["url"] = "auto", "file://"+filepath.Join(fx.src, name+".txt")
		groups = append(groups, g)
	}
	fx.settings["feeds/ipv4"]["groups"] = groups
	fx.reply(t)
	return fx
}

func (fx *refusalBox) feed(t *testing.T, name string, rows ...string) {
	t.Helper()
	touch(t, filepath.Join(fx.src, name+".txt"), strings.Join(rows, "\n")+"\n")
}

func setOf(name string) string { return "ip-set/" + name + "/ipv4" }

// update runs an Update whose apply refuses the tables of the groups refused, which keep their entries, and loads the others.
func (fx *refusalBox) update(t *testing.T, req Request, refused ...string) {
	t.Helper()
	succeedApply(t, fx.loopFixture)
	if len(refused) > 0 {
		var failed []map[string]any
		for _, name := range refused {
			failed = append(failed, map[string]any{"id": setOf(name), "stage": fx.stage, "message": "Cannot allocate memory"})
		}
		b, err := json.Marshal(map[string]any{"version": 2, "failed": failed})
		if err != nil {
			t.Fatal(err)
		}
		failApply(t, fx.loopFixture, string(b), "1")
	}
	runs := fx.applyRuns(t)
	if _, err := fx.run(t, req); (err != nil) != (len(refused) > 0) {
		t.Fatalf("run with %q refused = %v", refused, err)
	}
	if fx.applyRuns(t) != runs+1 {
		t.Fatalf("the apply ran %d times, want once", fx.applyRuns(t)-runs)
	}
	for _, name := range []string{"First", "Second", "Third", "DNSBLIP"} {
		if !slices.Contains(refused, name) {
			fx.firewall[setOf(name)] = storeMembers(t, fx.storeOf(), setOf(name))
		}
	}
}

// unblocked is each address of the lists of the groups names that no table in the firewall holds.
func (fx *refusalBox) unblocked(t *testing.T, names ...string) []string {
	t.Helper()
	held := slices.Concat(slices.Collect(maps.Values(fx.firewall))...)
	out := []string{}
	for _, name := range names {
		text, err := os.ReadFile(filepath.Join(fx.src, name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range strings.Fields(string(text)) {
			if !slices.Contains(held, row) && !slices.Contains(out, row) {
				out = append(out, row)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (fx *refusalBox) wantSets(t *testing.T, when string, want map[string][]string) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if got := storeMembers(t, fx.storeOf(), setOf(name)); !slices.Equal(got, want[name]) {
			t.Errorf("%s, %s: expected %q, actual %q", when, name, want[name], got)
		}
	}
}

// generations is the generation of each set and the pipeline's saved state.
func (fx *refusalBox) generations(t *testing.T) (map[string]uint64, string) {
	t.Helper()
	gens := map[string]uint64{}
	for _, name := range []string{"First", "Second", "Third", "DNSBLIP"} {
		gens[name] = generation(t, fx.storeOf(), setOf(name)).Generation
	}
	state, err := os.ReadFile(filepath.Join(fx.state, ipStateName))
	if err != nil {
		t.Fatal(err)
	}
	return gens, string(state)
}

// deduplicated is the sets with each address in the first list that holds it alone.
var deduplicated = map[string][]string{"First": {"151.101.1.7", "93.184.216.1", "93.184.216.2", "93.184.216.3"},
	"Second": {"93.184.217.1"}, "Third": {"93.184.218.1"}, "DNSBLIP": {}}

// Scenario Outline: the lists after a refused one keep what they share with it
// GIVEN De-Duplication on, and the first table, the second or both refused at the first load, or the first one's body not read
// WHEN the next Update runs, and the firewall refuses the same tables again
// THEN every address of the other lists is in a table that loaded, and a refused list is what it is without a failure, but for what
// it shares with another refused one; an Update later nothing changed again.
// WHEN the refused tables load, and one more Update runs
// THEN the shared addresses leave the other lists, and lists and state are what they are without a failure.
func TestARefusedTableStandsInForNoOtherList(t *testing.T) {
	never := newRefusalBox(t)
	never.update(t, manual())
	never.wantSets(t, "without a failure", deduplicated)
	_, wantState := never.generations(t)
	for _, tc := range []struct {
		name, stage     string
		refused, others []string
		gap             []string // what no table holds after the first refusal: the defect, which lasts until the next Update
		want            map[string][]string
	}{
		{"the first", "apply", []string{"First"}, []string{"Second", "Third"}, []string{"93.184.216.1", "93.184.216.2", "93.184.216.3"},
			map[string][]string{"First": deduplicated["First"], "Second": {"93.184.216.1", "93.184.216.2", "93.184.217.1"},
				"Third": {"93.184.216.3", "93.184.218.1"}, "DNSBLIP": {"151.101.1.7"}}},
		{"the first, its body not read", "fetch", []string{"First"}, []string{"Second", "Third"}, []string{"93.184.216.1", "93.184.216.2", "93.184.216.3"},
			map[string][]string{"First": deduplicated["First"], "Second": {"93.184.216.1", "93.184.216.2", "93.184.217.1"},
				"Third": {"93.184.216.3", "93.184.218.1"}, "DNSBLIP": {"151.101.1.7"}}},
		{"the second", "apply", []string{"Second"}, []string{"First", "Third"}, []string{"93.184.217.1"},
			map[string][]string{"First": deduplicated["First"], "Second": deduplicated["Second"], "Third": {"93.184.217.1", "93.184.218.1"}, "DNSBLIP": {}}},
		{"the first two", "apply", []string{"First", "Second"}, []string{"Third"}, []string{"93.184.216.1", "93.184.216.3", "93.184.217.1"},
			map[string][]string{"First": deduplicated["First"], "Second": {"93.184.216.1", "93.184.216.2", "93.184.217.1"},
				"Third": {"93.184.216.1", "93.184.216.3", "93.184.217.1", "93.184.218.1"}, "DNSBLIP": {"151.101.1.7"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newRefusalBox(t)
			fx.stage = tc.stage
			fx.update(t, manual(), tc.refused...)
			fx.wantSets(t, "at the first load", deduplicated)
			if got := fx.unblocked(t, tc.others...); !slices.Equal(got, tc.gap) {
				t.Fatalf("before: expected %q in no table, actual %q", tc.gap, got)
			}
			fx.update(t, Request{Trigger: "apply"}, tc.refused...)
			if got := fx.unblocked(t, tc.others...); len(got) > 0 {
				t.Errorf("after the next Update no table holds %q of the lists %q", got, tc.others)
			}
			fx.wantSets(t, "while refused", tc.want)
			gens, state := fx.generations(t)
			fx.update(t, Request{Trigger: "apply"}, tc.refused...)
			if g, s := fx.generations(t); !maps.Equal(g, gens) || s != state {
				t.Errorf("refused again: generations %v, want %v; state kept %v", g, gens, s == state)
			}
			fx.update(t, Request{Trigger: "apply"}) // the retry that loads them
			fx.update(t, manual())
			fx.wantSets(t, "after it loaded", deduplicated)
			if got := fx.unblocked(t, "First", "Second", "Third"); len(got) > 0 {
				t.Errorf("after it loaded no table holds %q", got)
			}
			gens, state = fx.generations(t)
			if state != wantState {
				t.Errorf("after it loaded: state\n%s\nwant that of a box without a failure\n%s", state, wantState)
			}
			fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "parse"})
			if g, s := fx.generations(t); !maps.Equal(g, gens) || s != state {
				t.Errorf("one Update more: generations %v, want %v; state kept %v", g, gens, s == state)
			}
		})
	}
}

// GIVEN every table loaded
// WHEN the first list takes an address of the third one and its table is refused, so that it keeps its last good entries
// THEN after the next Update a table that loaded holds that address.
func TestAGrownTableThatIsRefusedStandsInForNoOtherList(t *testing.T) {
	fx := newRefusalBox(t)
	fx.update(t, manual())
	fx.feed(t, "First", append(slices.Clone(refusalFeeds["First"]), "93.184.218.1")...)
	fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "both"}, "First")
	if got := fx.unblocked(t, "Third"); !slices.Equal(got, []string{"93.184.218.1"}) {
		t.Fatalf("before: expected the address that moved in no table, actual %q", got)
	}
	fx.update(t, Request{Trigger: "apply"}, "First")
	if got := fx.unblocked(t, "Second", "Third"); len(got) > 0 {
		t.Errorf("after the next Update no table holds %q", got)
	}
}

// GIVEN every table loaded
// WHEN an apply cannot load the first table again though its set did not change, as after a boot that left it empty
// THEN the next Update keeps the shared addresses in the other lists: the store's applied generation does not show this failure.
func TestAnUnchangedTableThatIsRefusedStandsInForNoOtherList(t *testing.T) {
	fx := newRefusalBox(t)
	fx.update(t, manual())
	fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "parse"}, "First")
	fx.firewall[setOf("First")] = nil
	fx.update(t, Request{Trigger: "apply"}, "First")
	if got := fx.unblocked(t, "Second", "Third"); len(got) > 0 {
		t.Errorf("after the next Update no table holds %q", got)
	}
}

// GIVEN every table loaded
// WHEN an Update publishes a changed first list, its apply is deferred or crashes, so that no table is refused, and the next one runs
// THEN the other lists get no new generation: a set that waits for its first apply is no failed one.
func TestADeferredApplyIsNoRefusedTable(t *testing.T) {
	for name, exit := range map[string]string{"deferred": "75", "crashed": "255"} {
		t.Run(name, func(t *testing.T) {
			fx := newRefusalBox(t)
			fx.update(t, manual())
			fx.feed(t, "First", append(slices.Clone(refusalFeeds["First"]), "93.184.219.1")...)
			failApply(t, fx.loopFixture, "", exit)
			if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "both"}); err == nil || errors.Is(err, ErrDeferred) != (exit == "75") {
				t.Fatalf("run = %v", err)
			}
			gens, state := fx.generations(t)
			if r, err := fx.storeOf().Get(setOf("First"), nil); err != nil || r.Generation != 2 {
				t.Fatalf("before: First's generation %d (%v), want 2, which no apply loaded", r.Generation, err)
			}
			fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "parse"})
			if g, s := fx.generations(t); !maps.Equal(g, gens) || s != state {
				t.Errorf("the next Update: generations %v, want %v; state kept %v", g, gens, s == state)
			}
		})
	}
}

// GIVEN the first table refused
// WHEN the next apply is deferred, and Updates go on, or the resource store is lost
// THEN it still stands in for no other list: only an apply that loads it ends its failure.
func TestARefusalLastsUntilAnApplyLoadsTheTable(t *testing.T) {
	for name, between := range map[string]func(*testing.T, *refusalBox){
		"a deferred apply": func(t *testing.T, fx *refusalBox) {
			failApply(t, fx.loopFixture, "", "75")
			if _, err := fx.run(t, Request{Trigger: "apply"}); !errors.Is(err, ErrDeferred) {
				t.Fatalf("run = %v, want ErrDeferred", err)
			}
		},
		"a lost store": func(t *testing.T, fx *refusalBox) {
			if err := os.RemoveAll(fx.store); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newRefusalBox(t)
			fx.update(t, manual(), "First")
			between(t, fx)
			fx.update(t, Request{Trigger: "apply"}, "First")
			if got := fx.unblocked(t, "Second", "Third"); len(got) > 0 {
				t.Errorf("no table holds %q", got)
			}
		})
	}
}

// GIVEN a refused table of an Alias Deny group, one outside the Deny class, and the IPv6 one of a group with an IPv4 table too
// WHEN the next Update runs
// THEN no other set changes: the first stands in for no other list anyway, and a table answers for itself alone.
func TestARefusedTableChangesNoListThatDoesNotRestOnIt(t *testing.T) {
	for _, tc := range []struct {
		name, action, class string
		id                  string
	}{
		{"an Alias Deny group", "Alias_Deny", "deny", "ip-set/First/ipv4"},
		{"a Permit group", "Permit_Inbound", "permit", "ip-set/First/ipv4"},
		{"the other family", "Deny_Inbound", "deny", "ip-set/First/ipv6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newRefusalBox(t)
			g := fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)
			g["action"], g["listClass"] = tc.action, tc.class
			touch(t, filepath.Join(fx.src, "Six.txt"), "2606:2800:220:1::1\n")
			six := group("First", "Deny_Inbound", "deny", "Six")
			six["updateFrequency"] = "01hour"
			f := six["feeds"].([]any)[0].(map[string]any)
			f["format"], f["url"] = "auto", "file://"+filepath.Join(fx.src, "Six.txt")
			fx.settings["feeds/ipv6"] = map[string]any{"groups": []any{six}}
			fx.reply(t)
			fx.update(t, manual())
			gens, state := fx.generations(t)
			alias, ok := apply.Alias(tc.id)
			if !ok {
				t.Fatalf("%s has no alias", tc.id)
			}
			failApply(t, fx.loopFixture, `{"version":2,"failed":[{"id":"`+tc.id+`","stage":"apply","message":"no"}]}`, "1")
			if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
				t.Fatal("run = nil, want the apply's failure")
			}
			if open := recordOf(t, fx.state).Open; !slices.Contains(open, OpenFailure{"ip", alias, "apply"}) {
				t.Fatalf("before: open failures %v, want %s's", open, alias)
			}
			fx.update(t, Request{Trigger: "apply"})
			now, s := fx.generations(t)
			if !maps.Equal(now, gens) {
				t.Errorf("generations %v, want %v", now, gens)
			}
			// the IPv6 group is one that may stand in for others, so its failure is noted
			if tc.name != "the other family" && s != state {
				t.Errorf("state\n%s\nwant it kept\n%s", s, state)
			}
		})
	}
}

// GIVEN an IPv4 and an IPv6 set of each of two groups, which share an address in both families
// WHEN the first group's table of one family is refused
// THEN the second group keeps the shared address in that family alone.
func TestARefusedTableAnswersForItsOwnFamilyAlone(t *testing.T) {
	t.Parallel()
	const v4, v6 = "ip-set/B/ipv4", "ip-set/B/ipv6"
	for alias, want := range map[string]map[string][]string{
		"pfB_A_v4": {v4: {"192.0.2.1", "192.0.2.2"}, v6: {"2001:db8::2"}},
		"pfB_A_v6": {v4: {"192.0.2.2"}, v6: {"2001:db8::1", "2001:db8::2"}},
	} {
		t.Run(alias, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			for name, text := range map[string]string{"A_v4": "192.0.2.1\n", "B_v4": "192.0.2.1\n192.0.2.2\n", "A_v6": "2001:db8::1\n",
				"B_v6": "2001:db8::1\n2001:db8::2\n"} {
				parsed(t, s, name, text)
			}
			groups := []any{denyOf("A", "Deny_Both"), denyOf("B", "Deny_Both")}
			in := IPInput{Settings: ipSettings(groups, groups)}
			in.Settings["policy/ip"] = map[string]any{"dedup": true}
			wantBodies(t, s, in, map[string][]string{v4: {"192.0.2.2"}, v6: {"2001:db8::2"}})
			in.Refused = map[string]bool{alias: true}
			wantBodies(t, s, in, want)
		})
	}
}

// Scenario: a refusal by a limit ends when the set fits
// GIVEN a limit of 3 entries for a table, a list of 3 rows, and a second one that holds them too and, at first, 4 rows of its own
// WHEN its table is refused, and it then has one row of its own
// THEN it still yields the shared rows to the first list, whose table loaded, so that it fits and loads, and stays loaded.
func TestARefusedListYieldsToALoadedOneSoThatItFitsALimit(t *testing.T) {
	t.Parallel()
	const limit, shared = 3, "192.0.2.1\n192.0.2.3\n192.0.2.5\n"
	s := ipTree(t)
	parsed(t, s, "A_v4", shared)
	parsed(t, s, "B_v4", shared+"198.51.100.1\n198.51.100.3\n198.51.100.5\n198.51.100.7\n")
	in := IPInput{Settings: ipSettings([]any{denyOf("A", "Deny_Both"), denyOf("B", "Deny_Inbound")}, nil)}
	in.Settings["policy/ip"] = map[string]any{"dedup": true}
	update := func() []string { // builds the sets and loads those within the limit
		in.Refused = map[string]bool{}
		refused := []string{}
		for _, r := range build(t, s, in).Resources {
			if r.Entries > limit {
				alias, _ := apply.Alias(r.ID)
				in.Refused[alias] = true
				refused = append(refused, r.ID)
			}
		}
		return refused
	}
	if got := update(); !slices.Equal(got, []string{"ip-set/B/ipv4"}) {
		t.Fatalf("before: refused %q, want B", got)
	}
	parsed(t, s, "B_v4", shared+"198.51.100.1\n")
	for n := range 3 {
		refused := in.Refused
		out := build(t, s, in)
		if got := body(t, s.Store, "ip-set/B/ipv4"); !slices.Equal(got, []string{"198.51.100.1"}) {
			t.Errorf("Update %d after %v was refused: B holds %q, want its own row alone", n, refused, got)
		}
		if r, _ := resourceOf(out, "ip-set/B/ipv4"); r.Generation != 2 {
			t.Errorf("Update %d: B's generation %d, want 2", n, r.Generation)
		}
		if got := update(); len(got) > 0 {
			t.Errorf("Update %d: refused %q, want none", n, got)
		}
	}
}

// Scenario Outline: the /24 Reputation puts in the place of rows, and a refused table
// GIVEN a limit of 2 rows for each /24, a /24 with 3 rows over two lists, and one of the two tables refused
// WHEN the sets are built with dMax or with pMax
// THEN a loaded list holds the /24, and a refused one after it still yields it.
func TestARefusedTableHoldsNoReputationNetworkForAnotherList(t *testing.T) {
	t.Parallel()
	net, none := []string{"198.51.100.0/24"}, []string{}
	for mode, policy := range map[string]map[string]any{"pMax": {"pMax": true, "pMaxLimit": int64(2)},
		"dMax": {"dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"}} {
		for _, dedup := range []bool{false, true} {
			for _, tc := range []struct {
				refused string
				b       []string
			}{{"", none}, {"pfB_A_v4", net}, {"pfB_B_v4", none}} {
				t.Run(fmt.Sprintf("%s, De-Duplication %t, refused %q", mode, dedup, tc.refused), func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = func(string) string { return "XX" }
					parsed(t, s, "A_v4", "198.51.100.1\n198.51.100.3\n")
					parsed(t, s, "B_v4", "198.51.100.5\n")
					in := IPInput{Settings: ipSettings([]any{denyOf("A", "Deny_Both"), denyOf("B", "Deny_Both")}, nil), Refused: map[string]bool{tc.refused: true}}
					in.Settings["policy/ip"] = maps.Clone(policy)
					in.Settings["policy/ip"]["dedup"] = dedup
					wantBodies(t, s, in, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": tc.b})
				})
			}
		}
	}
}

// Scenario Outline: a refusal outside the apply window does not bring the recompute for the country database forward (issue #5159)
// GIVEN dMax with a limit of 2, three addresses of one /24 blocked one by one as there was no country database, and their table
// refused, or refused and then loaded by the next apply
// WHEN the database is there, and a scheduled Update that finds the feed unchanged runs outside the window
// THEN it leaves the addresses as they are, and the next Update inside the window blocks the /24.
func TestARefusalDoesNotBringTheCountryRecomputeForward(t *testing.T) {
	const id = "ip-set/Abuse/ipv4"
	single, scheduled := []string{"111.235.160.1", "111.235.160.2", "111.235.160.3", "93.184.217.1"}, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
	prev := loopNow
	t.Cleanup(func() { loopNow = prev })
	loopNow = func() time.Time { return time.Date(2026, 6, 10, 12, 0, 0, 0, time.Local) }
	for name, loaded := range map[string]bool{"it begins": false, "it ends": true} {
		t.Run(name, func(t *testing.T) {
			fx := newLoopFixture(t)
			touch(t, filepath.Join(fx.src, "A.txt"), "111.235.160.1\n111.235.160.2\n111.235.160.3\n")
			fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"}
			fx.reply(t)
			update := func(req Request, fails bool, want []string) {
				t.Helper()
				if _, err := fx.run(t, req); (err != nil) != fails {
					t.Fatalf("%s Update = %v, want an error: %t", req.Trigger, err, fails)
				}
				if got := storeMembers(t, fx.storeOf(), id); !slices.Equal(got, want) {
					t.Fatalf("%s Update: %s = %q, want %q", req.Trigger, id, got, want)
				}
			}
			update(manual(), false, single)
			failApply(t, fx, `{"version":2,"failed":[{"id":"`+id+`","stage":"apply","message":"no"}]}`, "1")
			update(Request{Trigger: "apply"}, true, single)
			succeedApply(t, fx)
			if loaded {
				update(Request{Trigger: "apply"}, false, single)
			}

			mmdb, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
			if err != nil {
				t.Fatal(err)
			}
			touch(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), string(mmdb))
			fx.settings["ingest"]["applyWindow"] = "05:00-06:00"
			fx.reply(t)
			update(scheduled, false, single)
			fx.settings["ingest"]["applyWindow"] = ""
			fx.reply(t)
			update(scheduled, false, []string{"111.235.160.0/24", "93.184.217.1"})
		})
	}
}
