//go:build !freebsd

package pfread

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// Without FreeBSD's pf a packet that can be is answered unavailable, once it is checked.
func TestSimulateWithoutPfIsUnavailable(t *testing.T) {
	_, err := Simulate(t.Context(), fwsim.Packet{In: "igb1", Proto: 1, ICMPType: 8, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.0.2.1")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("198.51.100.1")}}, nil)
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("got %v, want ErrUnavailable", err)
	}
}
