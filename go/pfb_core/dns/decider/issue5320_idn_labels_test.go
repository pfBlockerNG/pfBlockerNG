package decider

import (
	"strings"
	"testing"
)

// Issue #5320: a name takes the strongest action of its labels, and the verdict names the label whose box decided. GIVEN a name with a
// Latin+Cyrillic label, of the homoglyph box, and a suspicious or undecodable one, of the other box WHEN the boxes are set either way THEN it
// is blocked if either box blocks, and only alerts when both alert.
func TestANameTakesTheStrongestActionOfItsLabels(t *testing.T) {
	const mixed, suspicious, undecodable, legit = "xn--pple-43d", "xn--bnk-1ce", "xn--zz", "xn--mnchen-3ya"
	for _, c := range []struct {
		labels []string
		alone  string // the label that decides when only Block suspicious or malformed IDNs blocks; "" for none
	}{
		{[]string{mixed, suspicious}, suspicious},
		{[]string{suspicious, mixed}, suspicious},
		{[]string{mixed, undecodable}, undecodable},
		{[]string{mixed, undecodable, suspicious}, suspicious},
		{[]string{mixed, suspicious, undecodable}, suspicious},
		{[]string{mixed, legit}, ""},
	} {
		name := strings.Join(c.labels, ".") + ".com"
		for _, blocks := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
			action, by := IDN_ACT_ALERT, mixed
			switch {
			case blocks[0]:
				action = IDN_ACT_BLOCK
			case blocks[1] && c.alone != "":
				action, by = IDN_ACT_BLOCK, c.alone
			}
			alone := classifyIdn(by + ".com")
			got, verdict := idnConfusableAction(name, blocks[0], blocks[1])
			if got != action || verdict.severity != alone.severity || idnDualForm(verdict) != idnDualForm(&alone) {
				t.Errorf("%s with the boxes %v: %s by %q (%s), want %s by %q (%s)", name, blocks, got, idnDualForm(verdict), verdict.severity,
					action, idnDualForm(&alone), alone.severity)
			}
		}
	}
}

// Issue #5764: the port label of a TLSA or SRV name is a plain ASCII label, like the others of the name.
func TestAServiceLabelIsNoSuspiciousOne(t *testing.T) {
	for name, want := range map[string]string{"_443._tcp.xn--mnchen-3ya.de": IDN_ACT_NONE, "_25-1._tcp.xn--mnchen-3ya.de": IDN_ACT_NONE,
		"443_.xn--mnchen-3ya.de": IDN_ACT_BLOCK, "_443._tcp.xn--bnk-1ce.com": IDN_ACT_BLOCK} {
		if got, _ := idnConfusableAction(name, true, true); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}
