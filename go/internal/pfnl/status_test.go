package pfnl

import (
	"errors"
	"syscall"
	"testing"
)

// pfctl -d stops pf and keeps its rules: GETSTATUS tells whether it runs.
func TestRunningIsWhetherPfFilters(t *testing.T) {
	for _, running := range []bool{true, false} {
		k := &kernel{answer: func(cmd byte, a attrs) ([][]byte, syscall.Errno) {
			if cmd != 11 {
				return nil, syscall.EINVAL
			}
			v := uint8(0)
			if running {
				v = 1
			}
			return [][]byte{str(1, "igb0"), u8(2, v)}, 0
		}}
		if got, err := dial(t, k).Running(); err != nil || got != running {
			t.Errorf("got %v, %v, want %v", got, err, running)
		}
	}
}

// An anchor that goes between counting and reading them is refused as busy: the reader starts over, as after a reload.
func TestAnAnchorThatGoesWhileTheyAreReadIsAReload(t *testing.T) {
	k := &kernel{answer: func(cmd byte, a attrs) ([][]byte, syscall.Errno) {
		if cmd == 23 {
			return [][]byte{u32(2, 2)}, 0
		}
		if a.num(2) == 1 {
			return nil, syscall.EBUSY
		}
		return [][]byte{str(3, "client1")}, 0
	}}
	if _, err := dial(t, k).Anchors("openvpn"); !errors.Is(err, ErrReloaded) {
		t.Errorf("got %v, want ErrReloaded", err)
	}
}
