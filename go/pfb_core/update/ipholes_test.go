package update

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #1508 (owner, 2026-12-14): an IP unlock is a time-limited suppression that Core holds. Core keeps each one (address,
// table, expiry) in the store's ip-holes resource, which only Core writes; every build leaves a live one out of its table's
// set, which the Outpost mirrors, so an Update and a filter reload keep the hole. The set's metadata names the addresses the
// build left out, so Core can tell at the expiry whether a feed still lists the address.

// holeRow is an ip-holes row: the unlocked address, the table it was unlocked from and its expiry in Unix seconds.
func holeRow(address, table string, expires time.Time) string {
	return `{"address":"` + address + `","table":"` + table + `","expires":` + strconv.FormatInt(expires.Unix(), 10) + `}`
}

// pinLoopNow makes the loop's clock read now.
func pinLoopNow(t *testing.T, now time.Time) {
	t.Helper()
	prev := loopNow
	t.Cleanup(func() { loopNow = prev })
	loopNow = func() time.Time { return now }
}

// wantUnlocked fails t unless the metadata of id names want as the addresses its build left out.
func wantUnlocked(t *testing.T, s *resources.Store, id string, want ...string) {
	t.Helper()
	cur, err := s.Current(id)
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		Unlocked []string `json:"unlocked"`
	}
	if err := json.Unmarshal(cur.Metadata, &meta); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(meta.Unlocked, want) {
		t.Errorf("%s names %q as left out, want %q", id, meta.Unlocked, want)
	}
}

// Scenario: an IP unlocked for 5 minutes stays out of its table's set through an Update, and is back after the expiry.
//
// GIVEN a manual Update published pfB_Abuse_v4 with 93.184.216.1 and 93.184.217.1
// AND Core holds an unlock of 93.184.216.1 from pfB_Abuse_v4 for 5 minutes
// WHEN an Update rebuilds the table during the unlock
// THEN the set (the body the Outpost mirrors and a filter reload serves) leaves 93.184.216.1 out and keeps 93.184.217.1
// AND its metadata names 93.184.216.1 as left out, and the Update leaves Core's unlock as it is
// WHEN an Update runs after the expiry
// THEN the set holds 93.184.216.1 again, since feed A still lists it.
func TestAnUpdateKeepsAnUnlockedIPOutOfItsTableUntilItsExpiry(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	s := fx.storeOf()
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.1", "93.184.217.1"}) {
		t.Fatalf("before the unlock the set holds %v, want both feeds' addresses", got)
	}
	row := holeRow("93.184.216.1", "pfB_Abuse_v4", now.Add(5*time.Minute))
	if _, err := s.Publish("ip-holes", []string{row}, nil); err != nil {
		t.Fatalf("Core cannot hold the unlock: %v", err)
	}

	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.217.1"}) {
		t.Errorf("during the unlock an Update published %v, want 93.184.216.1 left out", got)
	}
	wantUnlocked(t, s, "ip-set/Abuse/ipv4", "93.184.216.1")
	if got := storeMembers(t, s, "ip-holes"); !slices.Equal(got, []string{row}) {
		t.Errorf("the Update left Core holding %v, want %v: only Core writes its unlocks", got, row)
	}

	pinLoopNow(t, now.Add(5*time.Minute))
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.1", "93.184.217.1"}) {
		t.Errorf("after the expiry an Update published %v, want 93.184.216.1 back", got)
	}
	wantUnlocked(t, s, "ip-set/Abuse/ipv4")
}

// Scenario: the unlock of an address inside a listed range leaves the rest of the range blocked.
func TestAnUnlockedIPInsideAListedRangeLeavesTheRestOfTheRangeInTheSet(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.0/30\n")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	s := fx.storeOf()
	if _, err := s.Publish("ip-holes", []string{holeRow("93.184.216.1", "pfB_Abuse_v4", now.Add(time.Minute))}, nil); err != nil {
		t.Fatalf("Core cannot hold the unlock: %v", err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got, want := storeMembers(t, s, "ip-set/Abuse/ipv4"), []string{"93.184.216.0", "93.184.216.2/31", "93.184.217.1"}; !slices.Equal(got, want) {
		t.Errorf("during the unlock the set holds %v, want %v", got, want)
	}
	wantUnlocked(t, s, "ip-set/Abuse/ipv4", "93.184.216.1")
}

// Scenario: an unlock from one table leaves the same address in every other table's set.
func TestAnUnlockFromAnotherTableLeavesTheSetAsItIs(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	s := fx.storeOf()
	if _, err := s.Publish("ip-holes", []string{holeRow("93.184.216.1", "pfB_Other_v4", now.Add(time.Minute))}, nil); err != nil {
		t.Fatalf("Core cannot hold the unlock: %v", err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.1", "93.184.217.1"}) {
		t.Errorf("an unlock from pfB_Other_v4 left pfB_Abuse_v4 holding %v, want both addresses", got)
	}
	wantUnlocked(t, s, "ip-set/Abuse/ipv4")
}

// Scenario: a listed range written with a zero-padded length (/030), which Core publishes as /30, is carved like /30.
func TestAnUnlockedIPInsideAZeroPaddedRangeLeavesTheRestOfTheRangeInTheSet(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.0/030\n")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	s := fx.storeOf()
	if _, err := s.Publish("ip-holes", []string{holeRow("93.184.216.1", "pfB_Abuse_v4", now.Add(time.Minute))}, nil); err != nil {
		t.Fatalf("Core cannot hold the unlock: %v", err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got, want := storeMembers(t, s, "ip-set/Abuse/ipv4"), []string{"93.184.216.0", "93.184.216.2/31", "93.184.217.1"}; !slices.Equal(got, want) {
		t.Errorf("during the unlock the set holds %v, want %v", got, want)
	}
}

// Scenario: an IPv6 unlock is carved out of the IPv6 range that holds it, and other rows stay as they are.
func TestAnIPv6UnlockIsCarvedOutOfItsRange(t *testing.T) {
	got, carved := punch([]string{"2001:db8::/126", "2001:db8::10"}, "ipv6", []netip.Addr{netip.MustParseAddr("2001:db8::1")})
	if want := []string{"2001:db8::/128", "2001:db8::2/127", "2001:db8::10"}; !slices.Equal(got, want) {
		t.Errorf("punch = %v, want %v", got, want)
	}
	if want := []string{"2001:db8::1"}; !slices.Equal(carved, want) {
		t.Errorf("punch left out %v, want %v", carved, want)
	}
}

// Scenario: an ip-holes row that cannot be read stops no Update: the build keeps every address in its table.
func TestAnUnreadableIPUnlockRowStopsNoUpdate(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	s := fx.storeOf()
	if _, err := s.Publish("ip-holes", []string{"not a row", holeRow("93.184.217.1", "pfB_Abuse_v4", now.Add(time.Minute))}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatalf("an apply over an unreadable ip-holes row = %v, want it to run", err)
	}
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.1"}) {
		t.Errorf("the set holds %v, want the readable unlock left out and the rest kept", got)
	}
}

// Scenario: a feed that drops the address during the unlock leaves nothing for the expiry to add.
//
// GIVEN 93.184.216.1 unlocked from pfB_Abuse_v4 for a minute
// WHEN feed A drops it before the expiry and an Update builds the feed
// THEN the set's metadata no longer names 93.184.216.1 as left out, so Core's expiry adds nothing
// AND an Update after the expiry leaves 93.184.216.1 out.
func TestAnExpiryAddsNothingWhenTheFeedDroppedTheAddress(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	s := fx.storeOf()
	if _, err := s.Publish("ip-holes", []string{holeRow("93.184.216.1", "pfB_Abuse_v4", now.Add(time.Minute))}, nil); err != nil {
		t.Fatalf("Core cannot hold the unlock: %v", err)
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.3\n")
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.3", "93.184.217.1"}) {
		t.Fatalf("after the feed changed the set holds %v, want feed A's new address and feed B's", got)
	}
	wantUnlocked(t, s, "ip-set/Abuse/ipv4")
	pinLoopNow(t, now.Add(time.Minute))
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, s, "ip-set/Abuse/ipv4"); !slices.Equal(got, []string{"93.184.216.3", "93.184.217.1"}) {
		t.Errorf("after the expiry the set holds %v, want 93.184.216.1 still out", got)
	}
}

// Scenario: TableID maps a table back to the resource it is applied from, and refuses any other name.
func TestTableIDIsTheResourceOfATable(t *testing.T) {
	for table, want := range map[string]string{
		"pfB_Abuse_v4":            "ip-set/Abuse/ipv4",
		"pfB_Abuse_v6":            "ip-set/Abuse/ipv6",
		"pfB_Deny_Aggregated_v4":  "ip-aggregate/deny/ipv4",
		"pfB_Match_Aggregated_v6": "ip-aggregate/match/ipv6",
		"pfB_Feed_Aggregated_v4":  "ip-set/Feed_Aggregated/ipv4",
		"pfB_Abuse":               "",
		"Abuse_v4":                "",
		"pfB_A-b_v4":              "",
	} {
		if got, ok := TableID(table); got != want || ok != (want != "") {
			t.Errorf("TableID(%q) = %q, %v; want %q", table, got, ok, want)
		}
	}
}
