package neighbours

import (
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#1621): the table read from the kernel is the one arp(8) and ndp(8) print. tests/smoke/test_smoke_client_policies.py runs
// it on pfSense, where the LAN client has an entry.
func TestTheKernelsNeighbourTable(t *testing.T) {
	printed := func() map[netip.Addr]link.Neighbour {
		var entries []neighbour
		names := map[int]string{}
		for _, c := range []struct{ command, line string }{{"arp", `\(([0-9.]+)\) at ([0-9a-f:]+) on (\S+) `}, {"ndp", `(?m)^([0-9a-f:]+(?:%\S+)?) +([0-9a-f:]+) +(\S+) `}} {
			out, err := exec.Command(c.command, "-an").Output()
			if err != nil {
				t.Fatalf("%s -an: %v", c.command, err)
			}
			for _, m := range regexp.MustCompile(c.line).FindAllStringSubmatch(string(out), -1) {
				var octets []string
				for _, o := range strings.Split(m[2], ":") { // ndp prints no leading zero
					octets = append(octets, strings.Repeat("0", 2-len(o))+o)
				}
				mac, err := net.ParseMAC(strings.Join(octets, ":"))
				if err != nil {
					t.Fatalf("%s: %v", m[0], err)
				}
				on, err := net.InterfaceByName(m[3])
				if err != nil {
					t.Fatalf("%s: %v", m[0], err)
				}
				names[on.Index] = on.Name
				entries = append(entries, neighbour{netip.MustParseAddr(m[1]), mac, on.Index})
			}
		}
		return holders(entries, names)
	}
	var got, want map[netip.Addr]link.Neighbour
	for range 5 { // an entry may come or go between the two reads
		var err error
		if got, err = Read(); err != nil {
			t.Fatal(err)
		}
		if want = printed(); len(want) > 0 && maps.Equal(got, want) {
			t.Logf("%v", got)
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Errorf("the kernel's table = %v, arp and ndp print %v", got, want)
}
