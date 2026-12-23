//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// listedRig is killRig with the set files in sets and the platform's own addresses in own.
func listedRig(t *testing.T, sets map[string]string, own []string, table ...[]byte) (s *server, dial func() *net.UnixConn, k *fakeKernel) {
	t.Helper()
	dir := t.TempDir()
	for set, body := range sets {
		putSet(t, dir, set, body)
	}
	s, _ = newTestServer(t, dir)
	k = &fakeKernel{t: t, table: table, asked: make(chan struct{})}
	s.flows = k.open
	s.own = func(context.Context) (out []net.Addr, err error) {
		for _, a := range own {
			ip, n, err := net.ParseCIDR(a)
			if err != nil {
				t.Error(err)
				continue
			}
			out = append(out, &net.IPNet{IP: ip, Mask: n.Mask}) // as net.InterfaceAddrs gives it
		}
		return out, nil
	}
	return s, listening(t, s), k
}

func killListed(t *testing.T, dial func() *net.UnixConn, list string) (int, error) {
	t.Helper()
	a, err := askFor(t, dial, []string{"kill-listed"}, []byte(list))
	return a.Ended, err
}

// between is an entry of a connection from src to dst.
func between(src, dst string, id uint32) []byte {
	family := byte(2)
	if netip.MustParseAddr(src).Is6() {
		family = 10
	}
	return entryOf(family, tupleOf(src, dst, ports(6, 1, 2)), tupleOf(dst, src, ports(6, 2, 1)), id)
}

const setAbuse = "set ip-set/Abuse/ipv4\n"

// An address in a set ends the entries that have it in any of their four places, whatever set of the request holds it.
func TestAKillListedEndsTheConnectionsOfTheSetsAddresses(t *testing.T) {
	v4, v6 := entryOf(2, tcp4o, tcp4r, 1), entryOf(10, tcp6o, tcp6r, 2)
	dnat, snat := entryOf(2, tcp4o, dnatReply, 3), entryOf(2, snatOrig, snatReply, 4)
	other := between("192.0.2.50", "192.0.2.51", 5)
	for name, c := range map[string]struct {
		sets map[string]string
		list string
		want [][]byte
	}{
		"an original source, or a reply destination": {map[string]string{"pfB_Abuse_v4": "198.51.100.7\n"}, setAbuse, [][]byte{v4, dnat}},
		"an original destination":                    {map[string]string{"pfB_Abuse_v4": "203.0.113.4\n"}, setAbuse, [][]byte{snat}},
		"a reply source alone":                       {map[string]string{"pfB_Abuse_v4": "10.0.0.5\n"}, setAbuse, [][]byte{dnat}},
		"an original source alone":                   {map[string]string{"pfB_Abuse_v4": "10.0.0.9\n"}, setAbuse, [][]byte{snat}},
		"a reply destination alone":                  {map[string]string{"pfB_Abuse_v4": "192.0.2.1\n"}, setAbuse, [][]byte{v4, dnat, snat}},
		"two sets, of both families": {map[string]string{"pfB_Abuse_v4": "203.0.113.4\n", "pfB_Asia_v6": "2001:db8:77::/48\n"},
			setAbuse + "set ip-set/Asia/ipv6\n", [][]byte{v6, snat}},
		"a set that the request does not name": {map[string]string{"pfB_Abuse_v4": "", "pfB_Other_v4": "0.0.0.0/1\n128.0.0.0/1\n"}, setAbuse, nil},
		"no set":                               {map[string]string{"pfB_Abuse_v4": "198.51.100.7\n"}, "exempt 10.0.0.0/8\n", nil},
		"an empty request":                     {map[string]string{"pfB_Abuse_v4": "198.51.100.7\n"}, "", nil},
	} {
		_, dial, k := listedRig(t, c.sets, nil, v4, v6, dnat, snat, other)
		if n, err := killListed(t, dial, c.list); err != nil || n != len(c.want) {
			t.Errorf("%s: kill-listed = %d, %v; want %d ended", name, n, err, len(c.want))
		}
		t.Log(name)
		k.deletedAre(c.want...)
		if want := 1 + min(len(c.want), 1); k.dumps != want { // a second time only when a connection is to end
			t.Errorf("%s: the table was read %d times, want %d", name, k.dumps, want)
		}
	}
}

// The edges of the ranges of a set file, in any order, overlapping or named by an address inside, are in it; their neighbours are not.
func TestAKillListedTestsTheEdgesOfEachRange(t *testing.T) {
	far := map[bool]string{false: "192.0.2.50", true: "2001:db8:ffff::50"} // by family, in no set
	var table, want [][]byte
	for i, c := range []struct {
		address string
		listed  bool
	}{
		{"198.51.99.255", false}, {"198.51.100.0", true}, {"198.51.100.128", true}, {"198.51.100.255", true}, {"198.51.101.0", false},
		{"203.0.113.8", false}, {"203.0.113.9", true}, {"203.0.113.10", false}, {"255.255.255.255", true},
		{"2001:db8:0:ffff:ffff:ffff:ffff:ffff", false}, {"2001:db8:1::", true}, {"2001:db8:1:ffff:ffff:ffff:ffff:ffff", true}, {"2001:db8:2::", false},
		{"::1:0", true}, {"::1:1", false},
	} {
		e := between(c.address, far[netip.MustParseAddr(c.address).Is6()], uint32(i+1))
		table = append(table, e)
		if c.listed {
			want = append(want, e)
		}
	}
	_, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "255.255.255.255\n203.0.113.9\n198.51.100.128/25\n198.51.100.200/24\n",
		"pfB_Abuse_v6": "2001:db8:1::/48\n::1:0"}, nil, table...) // the last line without its end
	if n, err := killListed(t, dial, setAbuse+"set ip-set/Abuse/ipv6\n"); err != nil || n != len(want) {
		t.Errorf("kill-listed = %d, %v; want %d ended", n, err, len(want))
	}
	k.deletedAre(want...)
}

// An exempt address, or one in a range that an address inside names, ends no connection; one that also has a listed address that is not exempt ends.
func TestAKillListedLeavesOutExemptAddresses(t *testing.T) {
	host, net4, net6 := between("198.51.100.7", "192.0.2.50", 1), between("198.51.100.64", "192.0.2.50", 2), between("2001:db8:7::9", "2001:db8:ffff::50", 3)
	both := between("198.51.100.7", "198.51.100.8", 4)
	_, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.0/24\n", "pfB_Abuse_v6": "2001:db8::/33\n"}, nil, host, net4, net6, both)
	n, err := killListed(t, dial, "exempt 198.51.100.7\nexempt 198.51.100.100/26\nexempt 2001:DB8:7::/48\n"+setAbuse+"set ip-set/Abuse/ipv6\n")
	if err != nil || n != 1 {
		t.Errorf("kill-listed = %d, %v; want 1 ended", n, err)
	}
	k.deletedAre(both)
}

// A list that covers the networks of the platform's own interfaces, as a GeoIP one of its country does, ends no connection of a host
// there for that host's address, but does for a listed far end.
func TestAKillListedLeavesOutTheNetworksOfTheOwnInterfaces(t *testing.T) {
	const far4, far6, listed4, listed6 = "192.0.2.50", "2001:db8:ffff::50", "198.51.100.7", "2001:db8:7::7" // the first two in no set
	var table, want [][]byte
	for i, c := range []struct {
		from, to string
		ends     bool
	}{
		{"2001:db8:8::1", far6, false}, {"2001:db8:8::9", far6, false}, {"2001:db8:8:0:ffff:ffff:ffff:ffff", far6, false}, {"2001:db8:8::9", listed6, true},
		{"2001:db8:8:1::", far6, true}, {"203.0.113.1", far4, false}, {"203.0.113.127", far4, false}, {"203.0.113.9", listed4, true}, {"203.0.113.128", far4, true},
		{"198.51.100.1", far4, false}, {"198.51.100.2", far4, true}, {"2001:db8:9::1", far6, false}, {"2001:db8:9::2", far6, true}, // a mask of 0 bits: the address alone
	} {
		e := between(c.from, c.to, uint32(i+1))
		table = append(table, e)
		if c.ends {
			want = append(want, e)
		}
	}
	_, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.0/24\n203.0.113.0/24\n", "pfB_Abuse_v6": "2001:db8::/33\n"},
		[]string{"203.0.113.1/25", "2001:db8:8::1/64", "198.51.100.1/0", "2001:db8:9::1/0"}, table...)
	if n, err := killListed(t, dial, setAbuse+"set ip-set/Abuse/ipv6\n"); err != nil || n != len(want) {
		t.Errorf("kill-listed = %d, %v; want %d ended", n, err, len(want))
	}
	k.deletedAre(want...)
}

// routeOf is the kernel's message of a route: its family, prefix length and type, and its attributes.
func routeOf(family, bits, kind byte, attributes ...[]byte) []byte {
	return join([]byte{family, bits, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, kind, 0, 0, 0, 0}, join(attributes...))
}

func native32(n uint32) []byte { return binary.NativeEndian.AppendUint32(nil, n) }

// An interface is a WAN of a family when a default route of that family leaves through it, alone or as one of several next hops.
func TestTheUplinksAreTheInterfacesOfTheDefaultRoutes(t *testing.T) {
	hop := func(index uint32) []byte {
		gateway := attribute(unix.RTA_GATEWAY, 192, 0, 2, 1)
		return join(binary.NativeEndian.AppendUint16(nil, uint16(8+len(gateway))), []byte{0, 0}, native32(index), gateway)
	}
	out := func(index uint32) []byte { return attribute(unix.RTA_OIF, native32(index)...) }
	got := map[uplink]bool{}
	for _, body := range [][]byte{
		routeOf(unix.AF_INET, 0, unix.RTN_UNICAST, attribute(unix.RTA_GATEWAY, 192, 0, 2, 1), out(2)),
		routeOf(unix.AF_INET, 24, unix.RTN_UNICAST, out(3)),
		routeOf(unix.AF_INET, 0, unix.RTN_UNREACHABLE, out(4)),
		routeOf(unix.AF_INET6, 0, unix.RTN_UNICAST, out(5)),
		routeOf(unix.AF_INET, 0, unix.RTN_UNICAST, attribute(unix.RTA_MULTIPATH, join(hop(6), hop(7))...)),
		routeOf(unix.AF_INET, 0, unix.RTN_UNICAST, attribute(unix.RTA_MULTIPATH, 4, 0, 0, 0, 8, 0, 0, 0)), // a next hop shorter than its header
		routeOf(unix.AF_INET, 0, unix.RTN_UNICAST)[:11],
	} {
		addUplinks(got, body)
	}
	if want := (map[uplink]bool{{unix.AF_INET, 2}: true, {unix.AF_INET6, 5}: true, {unix.AF_INET, 6}: true, {unix.AF_INET, 7}: true}); !maps.Equal(got, want) {
		t.Errorf("the uplinks = %v, want %v", got, want)
	}
}

// An address that a temporary unlock took out of its set keeps its connections, and the rest of its range does not.
func TestAKillListedLeavesOutAnUnlockedAddress(t *testing.T) {
	unlocked, listed := between("198.51.100.7", "192.0.2.50", 1), between("198.51.100.8", "192.0.2.50", 2)
	_, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.0/24\n"}, nil, unlocked, listed)
	if o := hole(t, dial, "punch", "pfB_Abuse_v4", "198.51.100.7"); o.Exit != 0 {
		t.Fatalf("the punch = %+v", o)
	}
	if n, err := killListed(t, dial, setAbuse); err != nil || n != 1 {
		t.Errorf("kill-listed = %d, %v; want 1 ended", n, err)
	}
	k.deletedAre(listed)
}

// A set that is not there or does not read is named, and the others are tested.
func TestAKillListedNamesTheSetsItCannotTest(t *testing.T) {
	first, second := between("198.51.100.7", "192.0.2.50", 1), between("203.0.113.4", "192.0.2.50", 2)
	_, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.7\n", "pfB_Bad_v4": "192.0.2.99\nexample.org\n", "pfB_Last_v4": "203.0.113.4\n"}, nil, first, second)
	n, err := killListed(t, dial, "set ip-set/Gone/ipv4\n"+setAbuse+"set ip-set/Bad/ipv4\nset ip-set/Last/ipv4\n")
	if err == nil || !strings.Contains(err.Error(), "pfB_Gone_v4") || !strings.Contains(err.Error(), "pfB_Bad_v4") || strings.Contains(err.Error(), "pfB_Abuse_v4") || n != 2 {
		t.Errorf("kill-listed = %d, %v; want 2 ended and an error that names pfB_Gone_v4 and pfB_Bad_v4 alone", n, err)
	}
	k.deletedAre(first, second)
}

// Every line is checked before the kernel is asked anything: one bad line among good ones ends nothing.
func TestABadKillListedRequestEndsNothing(t *testing.T) {
	s, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.7\n"}, nil, entryOf(2, tcp4o, tcp4r, 1))
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.dir), "outside"), []byte("198.51.100.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "ip-set/Abuse/ipv4", "set", "set ", "set pfB_Abuse_v4", "set ../outside", "set ip-set/../../outside/ipv4", "set ip-set/Abuse/ipv5", "set ip-set/Abuse",
		"set ip-set/Abuse/ipv4 ", "set  ip-set/Abuse/ipv4", "SET ip-set/Abuse/ipv4", "set ip-set/Abuse/ipv4\x00", "set ip-set/" + strings.Repeat("a", 25) + "/ipv4", "set geo-catalog",
		"exempt", "exempt ", "exempt example.org", "exempt 192.0.2.0/33", "exempt 192.0.2.0/-1", "exempt 192.0.2.0/", "exempt 2001:db8::/129", "exempt fe80::1%eth0", "exempt fe80::%eth0/64",
		"exempt 192.0.2.1 192.0.2.2", "exempt 192.0.2.1-192.0.2.9", "kill 198.51.100.7"} {
		if n, err := killListed(t, dial, setAbuse+bad+"\nexempt 192.0.2.1\n"); n != 0 || err == nil || !strings.HasPrefix(err.Error(), "refused: ") || !strings.Contains(err.Error(), quote(bad)) {
			t.Errorf("kill-listed with the line %q = %d, %v; want it refused by name", bad, n, err)
		}
	}
	for _, args := range [][]string{{"kill-listed"}, {"kill-listed", "v4"}} {
		if err := ask(t, dial, args, nil); err == nil || !strings.HasPrefix(err.Error(), "refused: the kill-listed operation takes 1 arguments and 1 descriptors") {
			t.Errorf("%v without a list = %v; want it refused", args, err)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.opened != 0 {
		t.Errorf("the kernel was asked %d times, want never", k.opened)
	}
}

// What fails ends the request with an error, and what ended until then is told.
func TestAKillListedThatFailsTellsWhatItEnded(t *testing.T) {
	first, second, gone := between("198.51.100.7", "192.0.2.50", 1), between("198.51.100.8", "192.0.2.50", 2), between("198.51.100.9", "192.0.2.50", 3)
	sets := map[string]string{"pfB_Abuse_v4": "198.51.100.0/24\n"}

	s, dial, k := listedRig(t, sets, nil, first)
	s.own = func(context.Context) ([]net.Addr, error) { return nil, errors.New("no interfaces") }
	if n, err := killListed(t, dial, setAbuse); n != 0 || err == nil || !strings.Contains(err.Error(), "no interfaces") {
		t.Errorf("with its own addresses unknown kill-listed = %d, %v; want it to fail", n, err)
	}
	k.deletedAre()

	_, dial, k = listedRig(t, sets, nil, first)
	k.openErr = errors.New("no socket")
	if n, err := killListed(t, dial, setAbuse); n != 0 || err == nil || !strings.Contains(err.Error(), "cannot read the connection tracking table: no socket") {
		t.Errorf("with the table unread kill-listed = %d, %v; want it to fail", n, err)
	}
	k.deletedAre()

	_, dial, k = listedRig(t, sets, nil, first, second, gone)
	k.refuse = func(body []byte) unix.Errno {
		switch readConnection(body).addresses[0] {
		case netip.MustParseAddr("198.51.100.7"):
			return unix.EPERM
		case netip.MustParseAddr("198.51.100.9"):
			return unix.ENOENT
		}
		return 0
	}
	if n, err := killListed(t, dial, setAbuse); n != 1 || err == nil || !strings.Contains(err.Error(), "did not end 1 of 3 connections") {
		t.Errorf("with one refused and one gone kill-listed = %d, %v; want 1 ended and an error", n, err)
	}
	k.deletedAre(first, second, gone)
}

// An incomplete read is done again, the first as the second, and a connection that an address to end made between the two ends too.
func TestAKillListedReadsAnIncompleteTableAgain(t *testing.T) {
	first, later := between("198.51.100.7", "192.0.2.50", 1), between("198.51.100.7", "192.0.2.51", 2)
	_, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.7\n"}, nil, first, later)
	k.dump = func(n int, seq uint32) []datagram {
		flags, entries := uint16(0), [][]byte{first}
		if n%2 == 1 {
			flags = unix.NLM_F_DUMP_INTR
		}
		if n > 2 {
			entries = append(entries, later)
		}
		return []datagram{{b: dumped(seq, entries...)}, {b: doneWith(seq, flags, 0)}}
	}
	if n, err := killListed(t, dial, setAbuse); err != nil || n != 2 || k.dumps != 4 {
		t.Errorf("kill-listed = %d, %v after %d reads; want 2 ended after 4", n, err, k.dumps)
	}
	k.deletedAre(first, later)
}

// Core's hang-up ends a kill-listed at each step that can take long, and the next request runs.
func TestAHangUpEndsAKillListed(t *testing.T) {
	v4, v6 := between("198.51.100.7", "192.0.2.50", 1), between("198.51.100.8", "192.0.2.50", 2)
	for step, want := range map[string][][]byte{"the dump": nil, "the walk": nil, "a deletion": {nil}} {
		t.Log(step)
		s, dial, k := listedRig(t, map[string]string{"pfB_Abuse_v4": "198.51.100.0/24\n"}, nil, v4, v6)
		switch step {
		case "the dump":
			k.silent = ctMsgGet
		case "a deletion":
			k.silent = ctMsgDelete
		case "the walk": // a set file without an end
			fifo := filepath.Join(s.dir, "pfB_Slow_v4")
			if err := unix.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			go func() {
				f, err := os.OpenFile(fifo, os.O_WRONLY, 0) // waits for the walk to open it
				if err != nil {
					t.Error(err)
					return
				}
				defer f.Close()
				_, err = f.WriteString("203.0.113.9\n")
				for close(k.asked); err == nil; _, err = f.WriteString("203.0.113.9\n") { // until the walk closes it
				}
			}()
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c, gone := dial(), make(chan error, 1)
		go func() {
			_, err := link.AskTables(ctx, c, []string{"kill-listed"}, []byte(setAbuse+"set ip-set/Slow/ipv4\n"))
			gone <- err
		}()
		await(t, k.asked, gone, step)
		cancel() // Core gives up: AskTables closes the control channel
		take(t, gone, "the end of Core's wait")
		if _, err := askFor(t, dial, []string{"counts"}, nil); err != nil { // queued behind the abandoned kill-listed
			t.Fatalf("counts = %v", err)
		}
		k.deletedAre(want...)
	}
}
