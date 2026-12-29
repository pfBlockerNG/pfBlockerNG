// Package freeport gives tests a loopback port for a server that they start later.
package freeport

import (
	"net"
	"strconv"
	"sync/atomic"
	"testing"
)

// tried counts the ports Get tried.
var tried atomic.Int32

// Get is a loopback port free for UDP and TCP, and no other test's until t ends (#4408): it is below the ports Linux gives out by
// default (from 32768), so that no other socket gets it before the test binds it (#4779), and an abstract Unix socket keeps the other
// test processes off it.
func Get(t testing.TB) int {
	t.Helper()
	const first, ports = 20000, 10000
	for range ports {
		port := first + int(tried.Add(1))%ports
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		held, err := net.Listen("unix", "@pfb-core-test-port-"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		u, err := net.ListenPacket("udp4", address)
		if err == nil {
			_ = u.Close()
			var l net.Listener
			if l, err = net.Listen("tcp4", address); err == nil {
				_ = l.Close()
				t.Cleanup(func() { _ = held.Close() })
				return port
			}
		}
		_ = held.Close()
	}
	t.Fatal("no free port")
	return 0
}
