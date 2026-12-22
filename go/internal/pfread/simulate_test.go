package pfread

import (
	"errors"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// A packet that cannot be is refused before pf is read, so it is the caller's error and not pf's.
func TestSimulateRefusesAPacketBeforeReadingPf(t *testing.T) {
	_, err := Simulate(t.Context(), fwsim.Packet{In: "igb1"})
	if err == nil || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInternal) {
		t.Errorf("got %v, want the simulator's refusal of the packet", err)
	}
}
