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
	"strings"
	"syscall"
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
			if _, err := endConnections(t.Context(), s.flows, address); err != nil {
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
	if _, err := endConnections(t.Context(), func() (netfilter, error) {
		c, err := s.flows()
		return &beforeDeletion{c, &replace}, err
	}, address); err != nil {
		t.Errorf("the kill of an entry that is gone = %v, want no error", err)
	}
	if got := connectionsOf(t, s, "127.0.0.7"); len(newer) != 1 || len(seen) != 1 || !slices.EqualFunc(got, newer, slices.Equal) {
		t.Errorf("entries of 127.0.0.7: seen %x, newer %x, after the kill %x; want the newer one left", seen, newer, got)
	}
}

// liveKillListed ends the connections of the addresses in set files, after liveKill and with its rules. The host has an interface in each
// listed LAN, and plays the LAN's hosts and the far ends too: their networks are local to it, though no interface has them.
func liveKillListed(t *testing.T, s *server, dial func() *net.UnixConn) {
	t.Helper()
	for _, n := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64"} {
		localNetwork(t, n)
	}
	for _, n := range []string{"192.0.2.1/24", "2001:db8:1::1/64"} {
		p := netip.MustParsePrefix(n)
		routeRequest(t, unix.RTM_NEWADDR, join([]byte{familyOf(p.Addr()), byte(p.Bits()), unix.IFA_F_NODAD, 0}, binary.NativeEndian.AppendUint32(nil, 1),
			attribute(unix.IFA_LOCAL, p.Addr().AsSlice()...), attribute(unix.IFA_ADDRESS, p.Addr().AsSlice()...)))
	}
	port := echoServer(t)
	conns := []struct {
		name, from, to string
		ends           bool
		net.Conn
	}{
		{"a LAN host, over IPv6", "2001:db8:1::9", "2001:db8:3::9", false, nil},
		{"a LAN host to a listed address, over IPv6", "2001:db8:1::10", "2001:db8:2::7", true, nil},
		{"a LAN host", "192.0.2.9", "203.0.113.9", false, nil},
		{"a LAN host to a listed address", "192.0.2.10", "198.51.100.7", true, nil},
		{"the host itself", "192.0.2.1", "203.0.113.9", false, nil},
		{"an exempt address", "203.0.113.10", "198.51.100.8", false, nil},
		{"an unlisted address", "203.0.113.11", "203.0.113.9", false, nil},
	}
	for i := range conns {
		c, err := dialFrom(conns[i].from, conns[i].to, port)
		if err != nil {
			t.Fatalf("the connection of %s: %v", conns[i].name, err)
		}
		defer c.Close()
		if err := answered(c); err != nil {
			t.Fatalf("the connection of %s before the request: %v", conns[i].name, err)
		}
		conns[i].Conn = c
	}
	for family, from := range map[string]string{"v4": "192.0.2.10\n", "v6": "2001:db8:1::10\n"} { // resets what comes of an ended connection
		if err := ask(t, dial, []string{"replace", family}, []byte(from)); err != nil {
			t.Fatal(err)
		}
	}
	putSet(t, s.dir, "pfB_Live_v4", "192.0.2.0/24\n198.51.100.0/24\n")
	putSet(t, s.dir, "pfB_Live_v6", "2001:db8:1::/64\n2001:db8:2::/64\n")
	if n, err := killListed(t, dial, "set ip-set/Live/ipv4\nset ip-set/Live/ipv6\nexempt 198.51.100.8\n"); err != nil || n != 2 {
		t.Errorf("kill-listed = %d, %v; want the 2 connections to listed addresses ended", n, err)
	}
	for _, c := range conns {
		err := answered(c)
		if reset := errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE); reset != c.ends || err != nil && !reset {
			t.Errorf("after the request the connection of %s: %v; want it reset: %v", c.name, err, c.ends)
		}
	}

	// With a default route the interface is a WAN, whose other hosts are not local.
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		routeRequest(t, unix.RTM_NEWROUTE, routeOf(family, 0, unix.RTN_UNICAST, attribute(unix.RTA_OIF, native32(1)...)))
	}
	for family, from := range map[string]string{"v4": "192.0.2.9\n", "v6": "2001:db8:1::9\n"} {
		if err := ask(t, dial, []string{"replace", family}, []byte(from)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := killListed(t, dial, "set ip-set/Live/ipv4\nset ip-set/Live/ipv6\nexempt 198.51.100.8\n"); err != nil { // the number counts what the resets above left too
		t.Errorf("kill-listed on a WAN: %v", err)
	}
	for _, c := range conns {
		err := answered(c)
		if reset := errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.EPIPE); reset != strings.HasPrefix(c.name, "a LAN host") || err != nil && !reset {
			t.Errorf("after the request on a WAN the connection of %s: %v", c.name, err)
		}
	}
	liveBridge(t)
}

// liveBridge gives the host a bridge with a default route beside the loopback interface's: only of that one are the neighbours not local.
func liveBridge(t *testing.T) {
	t.Helper()
	const index = 77
	link := binary.NativeEndian.AppendUint32([]byte{unix.AF_UNSPEC, 0, 0, 0}, index)
	link = binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(link, unix.IFF_UP), unix.IFF_UP)
	routeRequest(t, unix.RTM_NEWLINK, join(link, attribute(unix.IFLA_IFNAME, []byte("wanbr\x00")...),
		attribute(unix.IFLA_LINKINFO, attribute(unix.IFLA_INFO_KIND, []byte("bridge")...)...)))
	for _, n := range []string{"198.18.0.1/24", "2001:db8:4::1/64"} {
		p := netip.MustParsePrefix(n)
		family := familyOf(p.Addr())
		routeRequest(t, unix.RTM_NEWADDR, join([]byte{family, byte(p.Bits()), unix.IFA_F_NODAD, 0}, native32(index),
			attribute(unix.IFA_LOCAL, p.Addr().AsSlice()...), attribute(unix.IFA_ADDRESS, p.Addr().AsSlice()...)))
		routeRequest(t, unix.RTM_NEWROUTE, routeOf(family, 0, unix.RTN_UNICAST, attribute(unix.RTA_OIF, native32(index)...), attribute(unix.RTA_PRIORITY, native32(9)...)))
	}
	own, err := ownNetworks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range own {
		got = append(got, a.String())
	}
	for _, want := range []string{"192.0.2.1/32", "2001:db8:1::1/128", "198.18.0.1/24", "2001:db8:4::1/64"} {
		if !slices.Contains(got, want) {
			t.Errorf("the platform's own networks are %q, want %s among them", got, want)
		}
	}
}

// localNetwork makes the addresses of network the host's, without an interface that has them.
func localNetwork(t testing.TB, network string) {
	t.Helper()
	p := netip.MustParsePrefix(network)
	routeRequest(t, unix.RTM_NEWROUTE, join([]byte{familyOf(p.Addr()), byte(p.Bits()), 0, 0, unix.RT_TABLE_LOCAL, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL}, make([]byte, 4),
		attribute(unix.RTA_DST, p.Addr().AsSlice()...), attribute(unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, 1)...)))
}

func familyOf(a netip.Addr) byte {
	if a.Is6() {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// routeRequest has the kernel make the route or the interface address of body.
func routeRequest(t testing.TB, kind uint16, body []byte) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Sendto(fd, answerTo(1, kind, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE, body), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, b, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, _, _ := nextMessage(b[:n])
	if errno, ok := m.errno(); !ok || errno != 0 {
		t.Fatalf("the route request %d of % x: %v", kind, body, errno)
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
	found, err := dumpConnections(t.Context(), s.flows, func(a netip.Addr) bool { return a.String() == address })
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
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, KeepAlive: -1, Control: func(network, _ string, c syscall.RawConn) (err error) {
		if network == "tcp6" { // from an address that is local without an interface that has it
			cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_FREEBIND, 1) })
			err = errors.Join(cerr, err)
		}
		return err
	}}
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
