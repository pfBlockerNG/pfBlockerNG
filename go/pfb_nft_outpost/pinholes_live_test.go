//go:build linux

package main

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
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
	neighbour(t, "wan0", []string{"198.18.0.1/24", "2001:db8:8::1/64"},
		[]string{"198.18.0.7/24", "198.18.0.8/24", "2001:db8:8::7/64", "2001:db8:8::8/64"})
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
	if _, err := try(link.PinholesPatch, link.PinholeChange{Open: []link.Pinhole{hole("10.9.0.10", "198.18.0.7", 60)}}); err == nil {
		t.Error("a patch before any replace = nil; want an error, so that Core sends the whole")
	}
	wants("before anything is set up", map[[2]string]string{{"10.9.0.10", "198.18.0.7"}: "none"})

	lan0 := []string{"lan0", "not-there"}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Open: []link.Pinhole{hole("10.9.0.10", "198.18.0.7", 600), hole("2001:db8:9::10", "2001:db8:8::7", 600)}})
	wants("after the replace", map[[2]string]string{
		{"10.9.0.10", "198.18.0.7"}: "allowed", {"10.9.0.10", "198.18.0.8"}: "denied", {"10.9.0.11", "198.18.0.7"}: "denied",
		{"2001:db8:9::10", "2001:db8:8::7"}: "allowed", {"2001:db8:9::10", "2001:db8:8::8"}: "denied", {"2001:db8:9::11", "2001:db8:8::7"}: "denied"})

	// what is exempt is allowed without a pinhole: networks and clients of either family, overlapping ones too, and an internal
	// interface's own networks, not what is behind a router there; the next replace without it denies again
	networks := func(all ...string) (parsed []netip.Prefix) {
		for _, n := range all {
			parsed = append(parsed, netip.MustParsePrefix(n))
		}
		return parsed
	}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, ExemptTo: networks("198.18.0.8/32", "198.18.0.8/31", "2001:db8:8::8/128"), ExemptFrom: networks("10.9.0.11/32", "2001:db8:9::11/128")})
	wants("with exempt networks", map[[2]string]string{
		{"10.9.0.10", "198.18.0.8"}: "allowed", {"10.9.0.10", "198.18.0.7"}: "denied", {"10.9.0.11", "198.18.0.7"}: "allowed",
		{"2001:db8:9::10", "2001:db8:8::8"}: "allowed", {"2001:db8:9::10", "2001:db8:8::7"}: "denied", {"2001:db8:9::11", "2001:db8:8::7"}: "allowed"})
	// clients that share: what a patch opens for them is open to each, and to nobody else, and a listing tells of it with its time
	shared := func(destination string, seconds int) link.Pinhole {
		return link.Pinhole{Shared: "0a1b2c3d", Destination: netip.MustParseAddr(destination), Seconds: seconds}
	}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Open: []link.Pinhole{shared("198.18.0.7", 600)}, Shared: []link.PinholeShare{{ID: "0a1b2c3d", From: networks("10.9.0.10/31", "2001:db8:9::10/128")}}})
	must(link.PinholesPatch, link.PinholeChange{Close: []link.Pinhole{shared("198.18.0.7", 0), shared("198.18.0.9", 0)}, Open: []link.Pinhole{shared("198.18.0.8", 600), shared("2001:db8:8::7", 600)}})
	wants("shared", map[[2]string]string{
		{"10.9.0.10", "198.18.0.8"}: "allowed", {"10.9.0.11", "198.18.0.8"}: "allowed", {"10.9.0.10", "198.18.0.7"}: "denied",
		{"2001:db8:9::10", "2001:db8:8::7"}: "allowed", {"2001:db8:9::11", "2001:db8:8::7"}: "denied"})
	if held := must(link.PinholesList, link.PinholeChange{}); len(held) != 2 || slices.ContainsFunc(held, func(h link.Pinhole) bool { return h.Shared != "0a1b2c3d" || h.Client.IsValid() || h.Seconds < 500 }) {
		t.Errorf("list = %+v; want the two that are shared", held)
	}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Internal: []string{"not-there", "wan0"}})
	if out, err := exec.Command("ip", "route", "add", "10.8.0.0/24", "via", "198.18.0.7").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	wants("with an internal interface", map[[2]string]string{{"10.9.0.10", "198.18.0.7"}: "allowed", {"2001:db8:9::10", "2001:db8:8::7"}: "allowed", {"10.9.0.10", "10.8.0.7"}: "denied"})
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0})
	wants("with nothing exempt", map[[2]string]string{{"10.9.0.11", "198.18.0.8"}: "denied", {"2001:db8:9::11", "2001:db8:8::8"}: "denied"})

	// Monitor has the kernel log what is denied, once for each connection, and marks as before
	calls := make(chan eventsCall, 1000)
	l := newNflog(7, takenBy(t, calls), t.Errorf)
	bound := make(chan error, 1)
	l.open = func(group uint16) (source, error) {
		src, err := openGroup(group)
		firstOutcome(bound, err)
		return src, err
	}
	stop := l.start()
	if err := take(t, bound, "the bind"); err != nil {
		t.Fatalf("the group cannot be opened: %v", err)
	}
	s.logGroup = "7"
	open := []link.Pinhole{hole("10.9.0.10", "198.18.0.7", 600), hole("2001:db8:9::10", "2001:db8:8::7", 600)}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Monitor: link.Everyone(), Open: open})
	// a TCP packet that opens no connection is of one that is over: denied, and not logged
	// (the flags byte alone, an ACK: "tcp flags set" writes the header length with it, and Linux 7.0 skips such a write)
	if out, err := lan("nft", "add table ip late; add chain ip late out { type filter hook output priority mangle; tcp dport 9 @th,104,8 set 0x10; }"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	_, _ = lan("timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/198.18.0.8/9")
	// a flow that nobody answers stays new to conntrack: when nothing drops it, as with Monitor alone, it is logged once, not for each packet
	nftRun(t, nftPath, strings.Replace(platform, "denied drop", "denied accept", 1))
	_, _ = lan("timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/198.18.0.8/10")
	_, _ = lan("bash", "-c", "exec 3<>/dev/udp/198.18.0.8/514; for i in 1 2 3 4 5; do echo x >&3; done")
	wants("with Monitor", map[[2]string]string{{"10.9.0.10", "198.18.0.7"}: "allowed"}) // first, so that its event would come before the others
	wants("with Monitor", map[[2]string]string{{"10.9.0.10", "198.18.0.8"}: "denied", {"2001:db8:9::11", "2001:db8:8::7"}: "denied"})
	seen := map[string]int{}
	for deadline := time.After(20 * time.Second); len(calls) > 0 || len(seen) < 4; {
		select {
		case c := <-calls:
			for _, e := range c.Events {
				if e.Rule != (firewall.Rule{ID: link.ZTAMonitorRule, List: link.ZTAList, Side: firewall.Destination}) || e.Action != firewall.Match || e.Interface != "lan0" || (e.TCPFlags == "S") != (e.Protocol.Name == "tcp") {
					t.Errorf("Monitor logged %+v", e)
				}
				seen[e.Protocol.Name+" "+e.Source.String()+" "+e.Destination.String()]++
			}
		case <-deadline:
			t.Fatalf("Monitor logged %v; want both denied pings, the connection and the flow", seen)
		}
	}
	if want := map[string]int{"icmp 10.9.0.10 198.18.0.8": 1, "tcp 10.9.0.10 198.18.0.8": 1, "udp 10.9.0.10 198.18.0.8": 1, "icmpv6 2001:db8:9::11 2001:db8:8::7": 1}; !maps.Equal(seen, want) {
		t.Errorf("Monitor logged %v; want %v", seen, want)
	}

	// Enforce rejects what is denied before the platform's rules see it, and tells the client so at once; what is allowed goes on
	counted := func(name string) (packets int) {
		t.Helper()
		out, err := exec.Command(nftPath, "list", "counter", "inet", "admin", name).Output()
		if err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(string(out), "packets ")
		packets, _ = strconv.Atoi(strings.Fields(after)[0])
		return packets
	}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Enforce: link.Everyone(), Open: open})
	wants("with Enforce", map[[2]string]string{{"10.9.0.10", "198.18.0.7"}: "allowed", {"2001:db8:9::10", "2001:db8:8::7"}: "allowed"})
	nftRun(t, nftPath, platform)
	for _, c := range []struct {
		answer  string
		command []string
	}{{"refused", []string{"bash", "-c", "exec 3<>/dev/tcp/198.18.0.8/11"}}, {"refused", []string{"bash", "-c", "exec 3<>/dev/tcp/2001:db8:8::8/11"}},
		{"From ", []string{"ping", "-n", "-c", "1", "-W", "9", "-I", "10.9.0.11", "198.18.0.7"}}} {
		if out, err := lan(c.command...); err == nil || !strings.Contains(string(out), c.answer) {
			t.Errorf("with Enforce, %q = %v: %s; want the answer of a reject, %q", c.command, err, out, c.answer)
		}
	}
	_, _ = lan("timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/198.18.0.8/9") // its packet opens no connection: rejected, and not logged
	if n := counted("denied"); n != 0 {
		t.Errorf("the platform's rules saw %d denied packets; want none", n)
	}
	seen = map[string]int{}
	for deadline := time.After(20 * time.Second); len(calls) > 0 || len(seen) < 3; {
		select {
		case c := <-calls:
			for _, e := range c.Events {
				if e.Rule != (firewall.Rule{ID: link.ZTAEnforceRule, List: link.ZTAList, Side: firewall.Destination}) || e.Action != firewall.Block || e.Interface != "lan0" {
					t.Errorf("Enforce logged %+v", e)
				}
				seen[e.Protocol.Name+" "+e.Destination.String()]++
			}
		case <-deadline:
			t.Fatalf("Enforce logged %v; want both connections and the ping", seen)
		}
	}
	stop()
	if want := map[string]int{"tcp 198.18.0.8": 1, "tcp 2001:db8:8::8": 1, "icmp 198.18.0.7": 1}; !maps.Equal(seen, want) {
		t.Errorf("Enforce logged %v; want %v", seen, want)
	}

	// a flow that nobody answers goes on when its pinhole closes, as one with a state in pf does, and a new one does not
	nftRun(t, nftPath, platform)
	flow, closed := make(chan struct{}), filepath.Join(t.TempDir(), "closed")
	go func() {
		defer close(flow)
		_, _ = lan("bash", "-c", "exec 3<>/dev/udp/198.18.0.7/515; echo x >&3; until [ -e "+closed+" ]; do sleep 0.1; done; for i in 1 2 3 4; do echo x >&3; done")
	}()
	for deadline := time.Now().Add(20 * time.Second); counted("allowed") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first packet of the flow was not allowed")
		}
	}
	must(link.PinholesPatch, link.PinholeChange{Close: open[:1]})
	if err := os.WriteFile(closed, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-flow
	going := counted("allowed")
	if going < 2 {
		t.Errorf("no packet of the flow was allowed after its pinhole closed")
	}
	_, _ = lan("bash", "-c", "exec 3<>/dev/udp/198.18.0.7/515; echo x >&3; echo x >&3")
	if n := counted("allowed"); n != going || counted("denied") != 0 {
		t.Errorf("a new flow after that: %d more allowed, %d denied reached the platform; want none", n-going, counted("denied"))
	}

	// the platform suspends Enforce with one command: what is denied stays marked, and the next replace has it reject again
	nftRun(t, nftPath, "flush chain inet pfb_zta enforce\n")
	wants("suspended", map[[2]string]string{{"10.9.0.10", "198.18.0.8"}: "denied", {"2001:db8:9::10", "2001:db8:8::7"}: "allowed"})
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Enforce: link.Everyone()})
	nftRun(t, nftPath, platform)
	_, _ = lan("ping", "-n", "-c", "1", "-W", "1", "-I", "10.9.0.10", "198.18.0.8")
	if n := counted("denied"); n != 0 {
		t.Errorf("after the next replace the platform's rules saw %d denied packets; want none", n)
	}
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Open: open})

	// one closes, one that was never open closes too, one opens, and one that closes and opens gets its new time
	must(link.PinholesPatch, link.PinholeChange{
		Close: []link.Pinhole{hole("2001:db8:9::10", "2001:db8:8::7", 0), hole("10.9.0.99", "198.18.0.99", 0), hole("10.9.0.10", "198.18.0.7", 0)},
		Open:  []link.Pinhole{hole("10.9.0.11", "198.18.0.8", 600), hole("10.9.0.10", "198.18.0.7", 9000)}})
	wants("after the patch", map[[2]string]string{{"10.9.0.10", "198.18.0.7"}: "allowed", {"10.9.0.11", "198.18.0.8"}: "allowed",
		{"10.9.0.11", "198.18.0.7"}: "denied", {"2001:db8:9::10", "2001:db8:8::7"}: "denied"})
	held := must(link.PinholesList, link.PinholeChange{})
	slices.SortFunc(held, func(a, b link.Pinhole) int { return a.Client.Compare(b.Client) })
	if len(held) != 2 || held[0].Client != netip.MustParseAddr("10.9.0.10") || held[0].Destination != netip.MustParseAddr("198.18.0.7") ||
		held[0].Seconds < 8900 || held[0].Seconds > 9000 || held[1].Client != netip.MustParseAddr("10.9.0.11") || held[1].Seconds < 500 || held[1].Seconds > 600 {
		t.Errorf("list = %+v; want the two that are open, with the time they have left", held)
	}

	// the kernel closes a pinhole itself when its time is over
	must(link.PinholesPatch, link.PinholeChange{Open: []link.Pinhole{hole("10.9.0.11", "198.18.0.8", 1)}})
	time.Sleep(1500 * time.Millisecond)
	wants("after its time", map[[2]string]string{{"10.9.0.11", "198.18.0.8"}: "denied"})

	// as many as Core holds, in one replace; a patch beside them stays quick
	var many []link.Pinhole
	for i := range 65536 {
		many = append(many, link.Pinhole{Client: netip.AddrFrom4([4]byte{10, byte(i >> 12), 0, 1}), Destination: netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), Seconds: 600})
	}
	start := time.Now()
	must(link.PinholesReplace, link.PinholeChange{Interfaces: lan0, Open: many})
	t.Logf("a replace with %d pinholes took %v", len(many), time.Since(start))
	start = time.Now()
	must(link.PinholesPatch, link.PinholeChange{Open: []link.Pinhole{hole("10.9.0.10", "198.18.0.8", 600)}})
	t.Logf("a patch beside them took %v", time.Since(start))
	wants("beside many", map[[2]string]string{{"10.9.0.10", "198.18.0.8"}: "allowed", {"10.9.0.10", "198.18.0.7"}: "denied"})
	if held := must(link.PinholesList, link.PinholeChange{}); len(held) != len(many)+1 {
		t.Errorf("list = %d pinholes; want %d", len(held), len(many)+1)
	}

	// no interface: nothing is marked, and nothing is left
	for range 2 {
		must(link.PinholesReplace, link.PinholeChange{})
	}
	wants("turned off", map[[2]string]string{{"10.9.0.10", "198.18.0.7"}: "none"})
	if out, err := exec.Command(nftPath, "list", "tables").Output(); err != nil || strings.Contains(string(out), "pfb_zta") {
		t.Errorf("tables after it is off = %s, %v; want ours gone", out, err)
	}
	if fmt.Sprint(must(link.PinholesList, link.PinholeChange{})) != "[]" {
		t.Error("a list after it is off is not empty")
	}
}
