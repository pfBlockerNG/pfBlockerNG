package pfread

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Issue #6135: pfread extracts pfSense rule labels into fwsim.Rule.Label and fwsim.Simulate propagates them to Step.Label.
func TestConvertAndSimulatePropagateRuleLabel(t *testing.T) {
	loaded := &Loaded{
		Rules: map[uint8][]pfnl.Rule{
			pfnl.Filter: {
				{
					Nr:      7,
					Action:  actDrop,
					Dir:     dirIn,
					Family:  afInet,
					Quick:   true,
					Labels:  []string{"id:1770000001", "USER_RULE: pfB_Test_v4"},
					Tracker: 1770000001,
				},
				{
					Nr:      8,
					Action:  actPass,
					Dir:     dirOut,
					Family:  afInet,
					Quick:   true,
					Labels:  []string{"id=1770000002", "tags=a", "descr=Allow outbound"},
					Tracker: 1770000002,
				},
			},
		},
	}
	rs := Convert(loaded)
	pkt := fwsim.Packet{
		In:    "igb1",
		Proto: protoTCP,
		Src:   fwsim.Endpoint{Addr: netip.MustParseAddr("192.0.2.8")},
		Dst:   fwsim.Endpoint{Addr: netip.MustParseAddr("198.51.100.7"), Port: fwsim.Ports{First: 443, Last: 443}},
	}
	res, err := fwsim.Simulate(rs, noEnv{}, pkt)
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if res.Verdict != fwsim.Blocked {
		t.Fatalf("Verdict = %v, want Blocked", res.Verdict)
	}
	last := res.Steps[len(res.Steps)-1]
	if last.Rule != "filter/7" || last.Label != "pfB_Test_v4" {
		t.Errorf("last step = %+v, want Rule=filter/7 Label=pfB_Test_v4", last)
	}
	if got := ruleLabel([]string{"id=1", "descr=My Rule", "USER_RULE: Other"}); got != "My Rule" {
		t.Errorf("ruleLabel(descr preferred) = %q, want My Rule", got)
	}
	if got := ruleLabel([]string{"id:1", "USER_RULE"}); got != "" {
		t.Errorf("ruleLabel(metadata only) = %q, want empty", got)
	}
	if got := ruleLabel([]string{"descr=", "USER_RULE: Fallback"}); got != "Fallback" {
		t.Errorf("ruleLabel(empty descr fallback) = %q, want Fallback", got)
	}
}
