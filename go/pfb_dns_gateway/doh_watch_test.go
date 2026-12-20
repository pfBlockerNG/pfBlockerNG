package main

import (
	"net"
	"sync"
	"testing"
)

// A DoH connection accepted while the ACL changes leaves the list of connections a deny ends once it closes, whether the
// change ended it or it closed by itself, and frees its slots: what is listed and held is only what is open.
func TestDoHConnectionsAcceptedWhileTheACLChangesLeaveTheListWhenClosed(t *testing.T) {
	r, _, addr := newDoHRig(t)
	denied := aclMixed + "access-control: " + clientAllowed + "/32 deny\n"

	stop := make(chan struct{})
	var flips sync.WaitGroup
	flips.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			rewriteACL(t, r, denied)
			rewriteACL(t, r, aclMixed)
		}
	})
	d := net.Dialer{Timeout: watchdog, LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientAllowed)}}
	for range 300 {
		c, err := d.Dial("tcp4", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	close(stop)
	flips.Wait()

	eventually(t, "every closed DoH connection to leave the list and free its slots", func() bool {
		return peersListed(r.g) == 0 && dohHeld(r.g, clientAllowed) == 0
	})
}
