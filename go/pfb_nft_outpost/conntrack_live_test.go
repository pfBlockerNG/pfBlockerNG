//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The platform's part: the sets, a rule that lets open connections go on, and the rules that block the listed addresses, whose
// reset tells the client at once. The zones and the redirected destination are for the entries that are harder to name, and the timeout lets
// the entries of UDP packets outlast a slow run.
const killTable = `table inet andaru {
	set crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; }
	set crowdsec_v6 { type ipv6_addr; flags interval; auto-merge; }
	ct timeout lasting {
		protocol udp;
		l3proto ip;
		policy = { unreplied : 600, replied : 600 }
	}
	chain keep {
		type filter hook output priority 0;
		udp dport 7007-7009 ct timeout set "lasting"
	}
	chain zones {
		type filter hook output priority raw;
		udp dport 7007 ct zone set 7
		udp dport 7008 ct original zone set 8
	}
	chain far_end {
		type nat hook output priority -100;
		ip daddr 127.0.0.80 dnat ip to 127.0.0.6
	}
	chain input {
		type filter hook input priority 0;
		ct state established,related accept
		ip saddr @crowdsec_v4 meta l4proto tcp reject with tcp reset
		ip daddr @crowdsec_v4 meta l4proto tcp reject with tcp reset
		ip6 saddr @crowdsec_v6 meta l4proto tcp reject with tcp reset
	}
}
`

// liveKill ends real connections over the loopback interface: part of TestLiveNftables, in its network namespace.
func liveKill(t *testing.T, nftPath string, s *server, dial func() *net.UnixConn) {
	t.Helper()
	loopbackUp(t)
	nftRun(t, nftPath, killTable)
	port := echoServer(t)
	open := func(from, to string) net.Conn {
		t.Helper()
		c, err := dialFrom(from, to, port)
		if err != nil {
			t.Fatalf("a connection from %s to %s: %v", from, to, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	conns := map[string]net.Conn{"IPv4": open("127.0.0.2", "127.0.0.1"), "IPv6": open("::1", "::1"),
		"redirected": open("127.0.0.5", "127.0.0.80"), "other": open("127.0.0.4", "127.0.0.1")}
	// state fails unless the connections named have ended and the others go on
	state := func(when string, ended ...string) {
		t.Helper()
		for name, c := range conns {
			err := answered(c)
			if reset := errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE); reset != slices.Contains(ended, name) || err != nil && !reset {
				t.Errorf("%s: the %s connection: %v; want those ended to be %v", when, name, err, ended)
			}
			if err != nil {
				delete(conns, name)
			}
		}
	}
	tables := func(list string, args ...string) {
		t.Helper()
		if err := ask(t, dial, args, []byte(list)); err != nil {
			t.Fatalf("%v %q = %v", args, list, err)
		}
	}
	state("before the listing")
	tables("127.0.0.2\n127.0.0.6\n", "replace", "v4")
	tables("::1\n", "replace", "v6")
	if c, err := dialFrom("127.0.0.2", "127.0.0.1", port); !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("a new connection of a listed address: %v, %v; want it refused", c, err)
	}
	state("after the listing")
	tables("127.0.0.2\n", "kill")
	state("after the kill of 127.0.0.2", "IPv4")
	tables("::1\n127.0.0.6\n", "kill") // 127.0.0.6 is in the reply direction alone
	state("after the kill of ::1 and 127.0.0.6", "IPv6", "redirected")

	// Entries in a zone are named with it; and a second kill of an address with no entries left is no error.
	for _, p := range []int{7007, 7008, 7009} {
		datagramTo(t, "127.0.0.7", 7000, p)
	}
	if got := connectionsOf(t, s, "127.0.0.7"); len(got) != 3 {
		t.Fatalf("%d entries of 127.0.0.7, want one a port", len(got))
	}
	tables("127.0.0.7\n", "kill")
	if got := connectionsOf(t, s, "127.0.0.7"); len(got) != 0 {
		t.Errorf("after the kill 127.0.0.7 has %d entries, want none, in a zone or not", len(got))
	}
	tables("127.0.0.7\n", "kill")

	// Between the dump and the deletion the connection ends and a newer one takes its tuple: that one stays.
	datagramTo(t, "127.0.0.7", 7000, 7009)
	seen := connectionsOf(t, s, "127.0.0.7")
	var newer [][]byte
	address := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.7"): true}
	replace := func() {
		for i := range 1000 { // the kernel makes the id from the entry's place in memory, which the newer one may get again
			if err := endConnections(t.Context(), s.flows, address); err != nil {
				t.Fatal(err)
			}
			datagramTo(t, "127.0.0.8", 8000+i, 7009) // takes the place the old entry left
			datagramTo(t, "127.0.0.7", 7000, 7009)
			if newer = connectionsOf(t, s, "127.0.0.7"); !slices.EqualFunc(newer, seen, slices.Equal) {
				return
			}
		}
		t.Fatal("the kernel gave the newer entry the old one's id 1000 times")
	}
	if err := endConnections(t.Context(), func() (netfilter, error) {
		c, err := s.flows()
		return &beforeDeletion{c, &replace}, err
	}, address); err != nil {
		t.Errorf("the kill of an entry that is gone = %v, want no error", err)
	}
	if got := connectionsOf(t, s, "127.0.0.7"); len(newer) != 1 || len(seen) != 1 || !slices.EqualFunc(got, newer, slices.Equal) {
		t.Errorf("entries of 127.0.0.7: seen %x, newer %x, after the kill %x; want the newer one left", seen, newer, got)
	}
}

// beforeDeletion runs run once, before the first deletion is sent.
type beforeDeletion struct {
	netfilter
	run *func()
}

func (c *beforeDeletion) Write(b []byte) (int, error) {
	if run := *c.run; run != nil && binary.NativeEndian.Uint16(b[4:]) == unix.NFNL_SUBSYS_CTNETLINK<<8|ctMsgDelete {
		*c.run = nil
		run()
	}
	return c.netfilter.Write(b)
}

// connectionsOf is the deletion of each entry of address: its tuple, zone and id.
func connectionsOf(t *testing.T, s *server, address string) [][]byte {
	t.Helper()
	found, err := dumpConnections(t.Context(), s.flows, map[netip.Addr]bool{netip.MustParseAddr(address): true})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// echoServer answers every byte on every address, and is its port. No keepalive probe of it or of a client makes a new entry.
func echoServer(t *testing.T) int {
	t.Helper()
	quiet := net.ListenConfig{KeepAlive: -1}
	ln, err := quiet.Listen(t.Context(), "tcp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func dialFrom(from, to string, port int) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, KeepAlive: -1}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // fails a stuck dial only
	defer cancel()
	return d.DialContext(ctx, "tcp", net.JoinHostPort(to, fmt.Sprint(port)))
}

// answered sends a byte and reads it back. The deadline fails a stuck connection only: one that ended is reset.
func answered(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, 1))
	return err
}

// datagramTo sends a UDP packet to 127.0.0.1, whose port need not be open: a refusal is of no concern.
func datagramTo(t *testing.T, from string, fromPort, port int) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(from), Port: fromPort})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
		t.Fatal(err)
	}
}
