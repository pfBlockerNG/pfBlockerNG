//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// neighbour is a network namespace of its own behind the veth interface name of this one, held by a process until the test ends.
func neighbour(t *testing.T, name string, here, there []string) (run func(args ...string) ([]byte, error)) {
	t.Helper()
	holder := exec.Command("unshare", "-n", "sh", "-c", "echo; exec cat")
	in, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = holder.Wait() })
	if _, err := out.Read(make([]byte, 1)); err != nil { // it is in its namespace now
		t.Fatal(err)
	}
	pid := strconv.Itoa(holder.Process.Pid)
	run = func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return exec.CommandContext(ctx, "nsenter", append([]string{"-n", "-t", pid}, args...)...).CombinedOutput()
	}
	must := func(out []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	ip := func(args ...string) { t.Helper(); must(exec.Command("ip", args...).CombinedOutput()) }
	ip("link", "add", name, "type", "veth", "peer", "name", "eth0", "netns", pid)
	for _, a := range here {
		ip("addr", "add", a, "dev", name, "nodad")
	}
	// no duplicate address detection: until it ends, a link asks for no neighbour, and the first packet is lost
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/accept_dad", []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	must(run("sh", "-c", "echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_dad"))
	ip("link", "set", name, "up")
	must(run("ip", "link", "set", "eth0", "up"))
	for _, a := range there {
		must(run("ip", "addr", "add", a, "dev", "eth0", "nodad"))
	}
	for _, a := range here {
		must(run("ip", "route", "add", "default", "via", netip.MustParsePrefix(a).Addr().String()))
	}
	return run
}

// livePinholes marks the packets that this namespace forwards from two clients to two hosts, and an administrator's own table acts
// on the marks: part of TestLiveNftables.
func livePinholes(t *testing.T, nftPath string) {
	t.Helper()
	for _, f := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(f, []byte("1"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lan := neighbour(t, "lan0", []string{"10.9.0.1/24", "2001:db8:9::1/64"},
		[]string{"10.9.0.10/24", "10.9.0.11/24", "2001:db8:9::10/64", "2001:db8:9::11/64"})
	neighbour(t, "wan0", []string{"198.51.100.1/24", "2001:db8:1::1/64"},
		[]string{"198.51.100.7/24", "198.51.100.8/24", "2001:db8:1::7/64", "2001:db8:1::8/64"})
	// the platform's own table: it counts the marks and keeps a bit of its own in the mark, before and after ours
	platform := `table inet admin {}
delete table inet admin
table inet admin {
	counter allowed { }
	counter denied { }
	counter none { }
	chain early { type filter hook forward priority filter - 20; meta mark set meta mark | 0x10000000; }
	chain forward { type filter hook forward priority filter;
		ct state != new accept
		meta mark == 0x50000000 counter name allowed accept
		meta mark == 0x90000000 counter name denied drop
		meta mark == 0x10000000 counter name none accept
	}
}
`
	nftRun(t, nftPath, platform)
	defer nftRun(t, nftPath, "delete table inet admin\n")
	s := newServer(t.TempDir(), "inet andaru", uint32(os.Getuid()), runNft(nftPath), t.Logf)
	s.peerUID = func(*net.UnixConn) (uint32, error) { return s.coreUID, nil }
	dial := listening(t, s)
	try := func(op string, c link.PinholeChange) ([]link.Pinhole, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return link.AskPinholes(ctx, dial(), op, c)
	}
	must := func(op string, c link.PinholeChange) []link.Pinhole {
		t.Helper()
		held, err := try(op, c)
		if err != nil {
			t.Fatalf("%s = %v", op, err)
		}
		return held
	}
	hole := func(client, destination string, seconds int) link.Pinhole {
		return link.Pinhole{Client: netip.MustParseAddr(client), Destination: netip.MustParseAddr(destination), Seconds: seconds}
	}
	// marked is how the first packet from client to destination counted in the administrator's table
	marked := func(client, destination string) string {
		t.Helper()
		nftRun(t, nftPath, platform) // the platform loads its ruleset again: the counters start over, and ours stays
		out, err := lan("ping", "-n", "-c", "1", "-W", "1", "-I", client, destination)
		answered := err == nil
		listed, lerr := exec.Command(nftPath, "list", "counters", "table", "inet", "admin").Output()
		if lerr != nil {
			t.Fatal(lerr)
		}
		words := strings.Fields(string(listed))
		var hit []string
		for i, w := range words {
			if w == "counter" && words[i+4] != "0" {
				hit = append(hit, words[i+1])
			}
		}
		if len(hit) != 1 || answered != (hit[0] != "denied") {
			t.Fatalf("%s to %s: answered %v, counted as %q: %s", client, destination, answered, hit, out)
		}
		return hit[0]
	}
	wants := func(when string, want map[[2]string]string) {
		t.Helper()
		for pair, mark := range want {
			if got := marked(pair[0], pair[1]); got != mark {
				t.Errorf("%s: %s to %s is marked %s; want %s", when, pair[0], pair[1], got, mark)
			}
		}
	}

	if held := must(link.PinholesList, link.PinholeChange{}); len(held) != 0 {
		t.Errorf("list before anything is set up = %v; want none", held)
	}
	if _, err := try(link.PinholesPatch, link.PinholeChange{Open: []link.Pinhole{hole("10.9.0.10", "198.51.100.7", 60)}}); err == nil {
		t.Error("a patch before any replace = nil; want an error, so that Core sends the whole")
	}
	if _, err := try(link.PinholesPatch, link.PinholeChange{}); err == nil {
		t.Error("an empty patch before any replace = nil; want an error: Core finds out with it whether the table is still there")
	}
	wants("before anything is set up", map[[2]string]string{{"10.9.0.10", "198.51.100.7"}: "none"})

	lan0 := []string{"lan0", "not-there"}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Open: []link.Pinhole{hole("10.9.0.10", "198.51.100.7", 600), hole("2001:db8:9::10", "2001:db8:1::7", 600)}})
	wants("after the replace", map[[2]string]string{
		{"10.9.0.10", "198.51.100.7"}: "allowed", {"10.9.0.10", "198.51.100.8"}: "denied", {"10.9.0.11", "198.51.100.7"}: "denied",
		{"2001:db8:9::10", "2001:db8:1::7"}: "allowed", {"2001:db8:9::10", "2001:db8:1::8"}: "denied", {"2001:db8:9::11", "2001:db8:1::7"}: "denied"})

	must(link.PinholesPatch, link.PinholeChange{})
	wants("after an empty patch", map[[2]string]string{{"10.9.0.10", "198.51.100.7"}: "allowed"})

	// one closes, one that was never open closes too, one opens, and one that closes and opens gets its new time
	must(link.PinholesPatch, link.PinholeChange{
		Close: []link.Pinhole{hole("2001:db8:9::10", "2001:db8:1::7", 0), hole("10.9.0.99", "198.51.100.99", 0), hole("10.9.0.10", "198.51.100.7", 0)},
		Open:  []link.Pinhole{hole("10.9.0.11", "198.51.100.8", 600), hole("10.9.0.10", "198.51.100.7", 9000)}})
	wants("after the patch", map[[2]string]string{{"10.9.0.10", "198.51.100.7"}: "allowed", {"10.9.0.11", "198.51.100.8"}: "allowed",
		{"10.9.0.11", "198.51.100.7"}: "denied", {"2001:db8:9::10", "2001:db8:1::7"}: "denied"})
	held := must(link.PinholesList, link.PinholeChange{})
	slices.SortFunc(held, func(a, b link.Pinhole) int { return a.Client.Compare(b.Client) })
	if len(held) != 2 || held[0].Client != netip.MustParseAddr("10.9.0.10") || held[0].Destination != netip.MustParseAddr("198.51.100.7") ||
		held[0].Seconds < 8900 || held[0].Seconds > 9000 || held[1].Client != netip.MustParseAddr("10.9.0.11") || held[1].Seconds < 500 || held[1].Seconds > 600 {
		t.Errorf("list = %+v; want the two that are open, with the time they have left", held)
	}

	// the kernel closes a pinhole itself when its time is over
	must(link.PinholesPatch, link.PinholeChange{Open: []link.Pinhole{hole("10.9.0.11", "198.51.100.8", 1)}})
	time.Sleep(1500 * time.Millisecond)
	wants("after its time", map[[2]string]string{{"10.9.0.11", "198.51.100.8"}: "denied"})

	// as many as Core holds, in one replace; a patch beside them stays quick
	var many []link.Pinhole
	for i := range 65536 {
		many = append(many, link.Pinhole{Client: netip.AddrFrom4([4]byte{10, byte(i >> 12), 0, 1}), Destination: netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), Seconds: 600})
	}
	start := time.Now()
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Open: many})
	t.Logf("a replace with %d pinholes took %v", len(many), time.Since(start))
	start = time.Now()
	must(link.PinholesPatch, link.PinholeChange{Open: []link.Pinhole{hole("10.9.0.10", "198.51.100.8", 600)}})
	t.Logf("a patch beside them took %v", time.Since(start))
	wants("beside many", map[[2]string]string{{"10.9.0.10", "198.51.100.8"}: "allowed", {"10.9.0.10", "198.51.100.7"}: "denied"})
	if held := must(link.PinholesList, link.PinholeChange{}); len(held) != len(many)+1 {
		t.Errorf("list = %d pinholes; want %d", len(held), len(many)+1)
	}

	// no interface: nothing is marked, and nothing is left
	for range 2 {
		must(link.PinholesReplace, link.PinholeChange{})
	}
	wants("turned off", map[[2]string]string{{"10.9.0.10", "198.51.100.7"}: "none"})
	if out, err := exec.Command(nftPath, "list", "tables").Output(); err != nil || strings.Contains(string(out), "pfb_zta") {
		t.Errorf("tables after it is off = %s, %v; want ours gone", out, err)
	}
	if fmt.Sprint(must(link.PinholesList, link.PinholeChange{})) != "[]" {
		t.Error("a list after it is off is not empty")
	}
}
