package update

import "testing"

// GIVEN dns.regexCap, the opt-in length cap of the Regex List and of every feed's regex rules
// WHEN the loop builds its stages
// THEN the DNSBL stage measures each feed's regex rules with it, as the decider serves them.
func TestTheLengthCapReachesTheDNSBLStage(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		fx := newLoopFixture(t)
		fx.settings["dns"]["regexCap"] = on
		fx.reply(t)
		u := fx.updater(t, manual())
		if err := u.snapshot(); err != nil {
			t.Fatal(err)
		}
		if err := u.workList(); err != nil {
			t.Fatal(err)
		}
		if got := u.shared.stage.RegexCap; got != on {
			t.Errorf("dns.regexCap %v: the DNSBL stage has %v", on, got)
		}
	}
}
