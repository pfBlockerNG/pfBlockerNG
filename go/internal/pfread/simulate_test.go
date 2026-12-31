package pfread

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// A packet that cannot be is refused before pf is read, so it is the caller's error and not pf's.
func TestSimulateRefusesAPacketBeforeReadingPf(t *testing.T) {
	_, err := Simulate(t.Context(), fwsim.Packet{In: "igb1"}, nil)
	if err == nil || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInternal) {
		t.Errorf("got %v, want the simulator's refusal of the packet", err)
	}
}

// Scenario (#6739): what is supposed of a table counts for the packet's destination alone, and every other question goes to the table.
func TestTheSupposedTablesAnswerForTheDestination(t *testing.T) {
	to, other := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.8")
	listed := netip.MustParsePrefix("198.51.100.0/24")
	table := supposing(func(name string, a netip.Addr) (netip.Prefix, bool, error) { return listed, name == "pfB_Ads_v4", nil }, to,
		map[string]bool{"pfB_Ads_v4": false, "pfB_Mine_v4": true})
	for _, c := range []struct {
		table string
		a     netip.Addr
		held  bool
	}{{"pfB_Ads_v4", to, false}, {"pfB_Ads_v4", other, true}, {"pfB_Mine_v4", to, true}, {"pfB_Mine_v4", other, false}, {"bogons", to, false}} {
		if _, held, err := table(c.table, c.a); held != c.held || err != nil {
			t.Errorf("%s in %s: %v %v, want %v", c.a, c.table, held, err, c.held)
		}
	}
}
