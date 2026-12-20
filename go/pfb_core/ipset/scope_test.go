package ipset

import (
	"slices"
	"testing"
)

// WHEN an inbound and an outbound list hold a row THEN the closing check reports no repeated row; WHEN two inbound lists hold
// another one, which the dedup should have left in the first alone, THEN it still reports that one, and only it (#5119).
func TestTheClosingCheckReportsARowRepeatedForOneDirectionOnly(t *testing.T) {
	in, out := Scope{Ingress: true}, Scope{Egress: true}
	got := Closing(ClosingIn{Dedup: true, Deny: []Feed{
		{Name: "A_v4", Text: "192.0.2.1\n192.0.2.2\n", Scope: in},
		{Name: "B_v4", Text: "192.0.2.1\n", Scope: out},
		{Name: "C_v4", Text: "192.0.2.2\n", Scope: in},
	}, Master: []string{"A_v4 192.0.2.1", "A_v4 192.0.2.2", "B_v4 192.0.2.1", "C_v4 192.0.2.2"}}).Sanity
	if want := []string{"192.0.2.2"}; !got.Passed || !slices.Equal(got.DupDeny, want) || !slices.Equal(got.DupMaster, want) {
		t.Errorf("expected a pass with %q repeated in both, actual %+v", want, got)
	}
}
