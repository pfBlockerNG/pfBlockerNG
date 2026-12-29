package freeport

import (
	"net"
	"strconv"
	"testing"
)

// Scenario (#4779): another program has the next port, but not on 127.0.0.1. A test that listens on ::1 or on every address would fail.
func TestGetPassesOverAPortInUseOnAnyAddress(t *testing.T) {
	for _, c := range []struct{ network, host string }{{"tcp", "::1"}, {"tcp", "127.0.0.2"}, {"udp", "::1"}, {"udp", "127.0.0.2"}} {
		t.Run(c.network+" "+c.host, func(t *testing.T) {
			next := Get(t) + 1
			address := net.JoinHostPort(c.host, strconv.Itoa(next))
			if c.network == "tcp" {
				l, err := net.Listen("tcp", address)
				if err != nil {
					t.Skip(err)
				}
				defer l.Close()
			} else {
				l, err := net.ListenPacket("udp", address)
				if err != nil {
					t.Skip(err)
				}
				defer l.Close()
			}
			if got := Get(t); got == next {
				t.Errorf("Get gave %d, which is in use on %s", got, c.host)
			}
		})
	}
}
