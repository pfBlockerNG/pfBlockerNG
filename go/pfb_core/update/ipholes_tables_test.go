package update

import (
	"slices"
	"testing"
	"time"
)

// Scenario: an Update leaves an unlocked address out of every Deny set it builds, whichever table it was unlocked from, and
// of no Native set but the unlock's own (issue #4716).
//
// GIVEN the Deny group Abuse (feeds A, B), and Extra with a Custom List, holding 93.184.216.1, and the Native groups Own and
// Other holding it too
// WHEN Core holds an unlock of it from pfB_Own_v4 and an Update runs
// THEN Abuse, Extra and Own leave it out and name it as left out, and Other still holds it
// WHEN the unlock has ended and an Update runs
// THEN every set holds it again.
func TestAnUpdateKeepsAnUnlockedIPOutOfEveryDenySet(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	pinLoopNow(t, now)
	fx := newLoopFixture(t)
	group := func(name, action, class string) map[string]any {
		return map[string]any{"name": name, "action": action, "listClass": class, "updateFrequency": "01hour", "customList": "93.184.216.1"}
	}
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), group("Extra", "Alias_Deny", "deny"),
		group("Own", "Alias_Native", "native"), group("Other", "Alias_Native", "native"))
	fx.settings["policy/ip"]["dedup"] = false // else one Deny set alone holds the address
	fx.reply(t)
	s := fx.storeOf()
	holds := func(id string) bool { return slices.Contains(storeMembers(t, s, id), "93.184.216.1") }
	ids := []string{"ip-set/Abuse/ipv4", "ip-set/Extra/ipv4", "ip-set/Own/ipv4", "ip-set/Other/ipv4"}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if !holds(id) {
			t.Fatalf("before the unlock %s holds %v", id, storeMembers(t, s, id))
		}
	}
	if err := SetIPHoles(s, []IPHole{{Address: "93.184.216.1", Table: "pfB_Own_v4", Expires: now.Add(time.Minute).Unix()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if got, want := holds(id), id == "ip-set/Other/ipv4"; got != want {
			t.Errorf("during the unlock %s holds the address: %v, want %v", id, got, want)
		}
	}
	wantUnlocked(t, s, "ip-set/Abuse/ipv4", "93.184.216.1")
	wantUnlocked(t, s, "ip-set/Other/ipv4")

	pinLoopNow(t, now.Add(time.Minute))
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if !holds(id) {
			t.Errorf("after the unlock %s holds %v", id, storeMembers(t, s, id))
		}
	}
}
