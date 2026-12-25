package neighbours

import (
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#1621): on Linux an unprivileged process reads the kernel's table, both address families. The entries are in a network
// namespace of the test's own, so no device of this machine is in the result.
func TestTheKernelsNeighbourTable(t *testing.T) {
	const inside = "PFB_NEIGHBOURS_INSIDE"
	if os.Getenv(inside) == "" {
		if out, err := exec.Command("unshare", "-rn", "ip", "link", "add", "pfbtest", "type", "dummy").CombinedOutput(); err != nil {
			t.Skipf("no network namespace of its own here: %v: %s", err, out)
		}
		script := `set -e
ip link add pfbtest type dummy
ip link set pfbtest up
ip neigh add 192.0.2.7 lladdr 02:00:00:00:00:01 dev pfbtest nud reachable
ip neigh add 192.0.2.8 lladdr 02:00:00:00:00:02 dev pfbtest nud stale
ip neigh add 192.0.2.9 dev pfbtest nud incomplete 2>/dev/null || true
ip -6 neigh add 2001:db8::7 lladdr 02:00:00:00:00:01 dev pfbtest nud permanent
exec "$0" -test.run '^TestTheKernelsNeighbourTable$' -test.v`
		run := exec.Command("unshare", "-rn", "sh", "-c", script, os.Args[0])
		run.Env = append(os.Environ(), inside+"=1")
		out, err := run.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	got, err := Read()
	maps.DeleteFunc(got, func(a netip.Addr, _ link.Neighbour) bool { return a.IsMulticast() }) // the interface's own groups
	one, two := link.Neighbour{MAC: "02:00:00:00:00:01", Interface: "pfbtest"}, link.Neighbour{MAC: "02:00:00:00:00:02", Interface: "pfbtest"}
	want := map[netip.Addr]link.Neighbour{netip.MustParseAddr("192.0.2.7"): one, netip.MustParseAddr("192.0.2.8"): two, netip.MustParseAddr("2001:db8::7"): one}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("Read = %v, %v, want %v", got, err, want)
	}
}
