package pfnl

import (
	"errors"
	"syscall"
	"testing"
)

// pf reads the anchors in a path by their index among those loaded now: one that comes or goes meanwhile moves the others, so a name
// may come twice and another not at all. A count that changed starts the read over.
func TestAnAnchorThatComesWhileTheyAreReadIsAReload(t *testing.T) {
	counts := 0
	k := &kernel{answer: func(cmd byte, a attrs) ([][]byte, syscall.Errno) {
		if cmd == 23 {
			counts++
			return [][]byte{u32(2, uint32(1+counts))}, 0 // a client connected after the first count
		}
		return [][]byte{str(3, []string{"client0", "client1", "client2"}[a.num(2)])}, 0
	}}
	if got, err := dial(t, k).Anchors("openvpn"); !errors.Is(err, ErrReloaded) {
		t.Errorf("got %v, %v, want ErrReloaded", got, err)
	}
}
