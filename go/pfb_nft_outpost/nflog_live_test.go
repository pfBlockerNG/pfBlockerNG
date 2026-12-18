//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// liveEvents has the kernel log packets over the loopback interface to NFLOG groups that readers hold: part of TestLiveNftables,
// in its network namespace.
func liveEvents(t *testing.T, nftPath string) {
	t.Helper()
	loopbackUp(t)
	var rules [2]strings.Builder // of the output and the input hook
	want := map[string]firewall.Event{}
	port := uint16(1000)
	for hook, direction := range []firewall.Direction{firewall.Out, firewall.In} {
		for _, c := range []struct {
			action  firewall.Action
			verdict string
		}{{firewall.Block, "drop"}, {firewall.Permit, "accept"}, {firewall.Match, ""}} {
			for _, f := range []struct{ nfproto, list, address string }{{"ipv4", "pfB_Live_v4", "127.0.0.1"}, {"ipv6", "pfB_Live_v6", "::1"}} {
				for side, proto := range map[firewall.Side]string{firewall.Source: "udp", firewall.Destination: "tcp"} {
					port++
					id := fmt.Sprint(1770000000 + int(port))
					fmt.Fprintf(&rules[hook], "\t\tmeta nfproto %s %s dport %d log group 5 prefix \"pfB %s %s %s %s\" %s\n",
						f.nfproto, proto, port, c.action, f.list, side, id, c.verdict)
					a := netip.MustParseAddr(f.address)
					e := firewall.Event{Rule: firewall.Rule{ID: id, List: f.list, Side: side}, Action: c.action, Interface: "lo",
						Direction: direction, Protocol: firewall.Protocol{Number: unix.IPPROTO_UDP, Name: "udp"}, Source: a, Destination: a,
						Ports: &firewall.Ports{Destination: port}}
					if proto == "tcp" {
						e.Protocol, e.TCPFlags = firewall.Protocol{Number: unix.IPPROTO_TCP, Name: "tcp"}, "S"
					}
					want[id] = e
				}
			}
		}
	}
	// A packet whose ports lie past 200 bytes of IPv6 destination options: the kernel copies the headers whole.
	const extended = "1770002001"
	fmt.Fprintf(&rules[0], "\t\tmeta nfproto ipv6 udp dport 2001 log group 5 prefix \"pfB block pfB_Live_v6 source %s\" drop\n", extended)
	want[extended] = firewall.Event{Rule: firewall.Rule{ID: extended, List: "pfB_Live_v6", Side: firewall.Source}, Action: firewall.Block,
		Interface: "lo", Direction: firewall.Out, Protocol: firewall.Protocol{Number: unix.IPPROTO_UDP, Name: "udp"},
		Source: netip.IPv6Loopback(), Destination: netip.IPv6Loopback(), Ports: &firewall.Ports{Destination: 2001}}
	nftRun(t, nftPath, "table inet events {\n\tchain output {\n\t\ttype filter hook output priority 0;\n"+rules[0].String()+
		"\t\tudp dport 2000 log group 6 prefix \""+blockPrefix+"\"\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0;\n"+rules[1].String()+"\t}\n}\n")

	began := time.Now()
	calls := make(chan eventsCall, 1000)
	l := newNflog(5, takenBy(t, calls), t.Errorf) // it has nothing to log: a refused bind fails the test with its reason
	bound := make(chan error, 1)
	var reader unix.Sockaddr
	l.open = func(group uint16) (source, error) {
		src, err := openGroup(group) // the kernel binds the group before the send of the request returns
		if err == nil {
			err = src.(netfilterSocket).raw.Control(func(fd uintptr) { reader, _ = unix.Getsockname(int(fd)) })
		}
		firstOutcome(bound, err)
		return src, err
	}
	stop := l.start()
	if err := take(t, bound, "the bind"); err != nil {
		t.Fatalf("the group cannot be opened: %v", err)
	}
	// Another process's message reaches the reader before any packet's, so its event would come with or before theirs.
	spoof(t, reader, packetMessage(0, "pfB block pfB_Spoofed_v4 source 1", join(ip4(6, 0), tcp(2))))

	// A second reader of the group is told why it gets nothing.
	if err := newNflog(5, nil, t.Logf).read(t.Context()); err == nil || !strings.Contains(err.Error(), "another reader holds the group") {
		t.Errorf("a second reader of the group: %v; want that another reader holds it", err)
	}

	for id, e := range want {
		options := ""
		if id == extended {
			options = "\x00\x18" + strings.Repeat("\x00", 198) // 8 bytes, and 24 times 8 more, of padding
		}
		knock(t, e, options)
	}
	got := map[string]firewall.Event{}
	for len(got) < len(want) {
		c := take(t, calls, fmt.Sprintf("the events of every rule (%d of %d came)", len(got), len(want)))
		if c.Lost != 0 {
			t.Errorf("%d events were lost, want none", c.Lost)
		}
		for _, e := range c.Events {
			if _, known := want[e.Rule.ID]; !known {
				t.Errorf("the event %+v is of no rule: another process than the kernel sent it", e)
				continue
			}
			if e.Time.Before(began.Add(-time.Minute)) || e.Time.After(time.Now().Add(time.Minute)) { // the kernel's clock, not a duration
				t.Errorf("the event's time is %v, want the packet's", e.Time)
			}
			if e.Ports == nil || e.Ports.Source == 0 {
				t.Errorf("the event %+v has no source port", e)
			}
			if e.Ports == nil {
				e.Ports = &firewall.Ports{} // for the comparison below
			}
			e.Ports.Source = 0
			e.Time = time.Time{}
			got[e.Rule.ID] = e
		}
	}
	stop()
	for _, id := range slices.Sorted(maps.Keys(want)) {
		if g, w := fmt.Sprintf("%+v %+v", got[id], *got[id].Ports), fmt.Sprintf("%+v %+v", want[id], *want[id].Ports); withoutPointers(g) != withoutPointers(w) {
			t.Errorf("rule %s: got %s, want %s", id, g, w)
		}
	}

	// A reader held back loses what its small buffer does not hold. Each packet is then either an event or counted as lost.
	const burst = 3000
	release := make(chan struct{})
	calls = make(chan eventsCall, 1000)
	held := newNflog(6, takenBy(t, calls), t.Errorf)
	bound = make(chan error, 1)
	held.open = func(group uint16) (source, error) {
		src, err := openGroup(group)
		if err == nil {
			err = src.(netfilterSocket).raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1) })
		}
		firstOutcome(bound, err)
		return heldSource{src, release}, err
	}
	stop = held.start()
	if err := take(t, bound, "the bind"); err != nil {
		t.Fatalf("the group cannot be opened: %v", err)
	}
	port2000, err := net.ListenPacket("udp", "127.0.0.1:2000") // an open port: a closed one's refusal would come back on a later write
	if err != nil {
		t.Fatal(err)
	}
	defer port2000.Close()
	sent, events, lost := 0, 0, 0
	send := func() {
		t.Helper()
		if _, err := port2000.WriteTo([]byte("x"), port2000.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		sent++
	}
	for range burst {
		send()
	}
	close(release)
	// Only a packet after a gap shows the gap: each call is answered with one more packet until the count is whole.
	for events+lost < sent {
		call := take(t, calls, fmt.Sprintf("the rest of %d packets (%d events and %d lost came)", sent, events, lost))
		events, lost = events+len(call.Events), lost+call.Lost
		if events+lost < sent {
			send()
		}
	}
	stop()
	if events+lost != sent || events == 0 || lost == 0 {
		t.Errorf("%d events and %d lost of %d packets, want some of each and every packet accounted for", events, lost, sent)
	}
	t.Logf("a reader held back: %d events and %d lost of %d packets", events, lost, sent)
}

// firstOutcome gives the first outcome of an open to bound. Nobody waits for that of a later try.
func firstOutcome(bound chan<- error, err error) {
	select {
	case bound <- err:
	default:
	}
}

// heldSource is a source whose reads wait for release.
type heldSource struct {
	source
	release <-chan struct{}
}

func (s heldSource) Read(b []byte) (int, bool, error) {
	<-s.release
	return s.source.Read(b)
}

// takenBy is a Core that takes every call, onto calls.
func takenBy(t *testing.T, calls chan<- eventsCall) func(context.Context, []byte) (int, error) {
	return func(_ context.Context, body []byte) (int, error) {
		var c eventsCall
		if err := json.Unmarshal(body, &c); err != nil {
			t.Errorf("Core cannot read %s: %v", body, err)
		}
		calls <- c
		return http.StatusOK, nil
	}
}

// withoutPointers cuts the one pointer an event's text holds.
func withoutPointers(s string) string {
	before, after, _ := strings.Cut(s, "Ports:0x")
	_, after, _ = strings.Cut(after, " ")
	return before + after
}

// spoof sends message to the netlink socket at to, as any process with CAP_NET_ADMIN can.
func spoof(t *testing.T, to unix.Sockaddr, message []byte) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Sendto(fd, message, 0, to); err != nil {
		t.Fatalf("a message to the reader's socket %+v: %v", to, err)
	}
}

// knock sends the packet that e's rule logs, with these IPv6 destination options. Nothing has to answer: a TCP connection is given up once its first packet is out.
func knock(t *testing.T, e firewall.Event, options string) {
	t.Helper()
	to := netip.AddrPortFrom(e.Destination, e.Ports.Destination)
	domain, address := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{Port: int(to.Port()), Addr: [4]byte{127, 0, 0, 1}})
	if to.Addr().Is6() {
		domain, address = unix.AF_INET6, &unix.SockaddrInet6{Port: int(to.Port()), Addr: to.Addr().As16()}
	}
	kind := unix.SOCK_DGRAM
	if e.Protocol.Number == firewall.TCP {
		kind = unix.SOCK_STREAM
	}
	fd, err := unix.Socket(domain, kind|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if options != "" {
		if err := unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_DSTOPTS, options); err != nil {
			t.Fatalf("the destination options: %v", err)
		}
	}
	if err := unix.Connect(fd, address); err != nil && err != unix.EINPROGRESS && err != unix.ECONNREFUSED {
		t.Fatalf("connect to %v: %v", to, err)
	}
	if kind == unix.SOCK_DGRAM {
		if _, err := unix.Write(fd, []byte("x")); err != nil && err != unix.EPERM { // EPERM: the rule dropped it on its way out
			t.Fatalf("write to %v: %v", to, err)
		}
	}
}

func loopbackUp(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	lo, err := unix.NewIfreq("lo")
	if err != nil {
		t.Fatal(err)
	}
	lo.SetUint16(unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, lo); err != nil {
		t.Fatalf("the loopback interface: %v", err)
	}
}
