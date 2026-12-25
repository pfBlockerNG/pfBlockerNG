//go:build linux

package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A pinholes request does not wait for a tables request, and one that nft fails is an error with nft's own words, without the
// addresses of the script's line, which nft repeats: they would be in Core's log.
func TestAPinholesRequestHasAQueueOfItsOwn(t *testing.T) {
	dir := t.TempDir()
	s, _ := newTestServer(t, dir)
	busy, release := make(chan struct{}), make(chan struct{})
	var script string
	fail := false
	s.nft = func(_ context.Context, args ...string) ([]byte, error) {
		if !slices.Contains(args, "-f") { // the tables request's
			close(busy)
			<-release
			return nil, nil
		}
		b, err := os.ReadFile(args[len(args)-1])
		if script = string(b); fail || err != nil {
			return []byte("/x/.pinholes-1.nft:2:1-9: Error: Could not process rule: No such file or directory\n" + script + "\n^^^^\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	dial := listening(t, s)
	counted := make(chan error, 1)
	c := dial()
	go func() {
		_, err := link.AskTables(context.Background(), c, []string{"counters"}, nil)
		counted <- err
	}()
	<-busy
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	change := link.PinholeChange{Open: []link.Pinhole{{Client: netip.MustParseAddr("10.0.0.1"), Destination: netip.MustParseAddr("198.51.100.7"), Seconds: 60}}}
	if _, err := link.AskPinholes(ctx, dial(), link.PinholesPatch, change); err != nil || !strings.Contains(script, "10.0.0.1 . 198.51.100.7") {
		t.Errorf("a patch beside a tables request that runs = %v, script %q; want it carried out", err, script)
	}
	fail = true
	if _, err := link.AskPinholes(ctx, dial(), link.PinholesPatch, change); err == nil || !strings.Contains(err.Error(), "No such file or directory") || strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("a patch that nft fails = %v; want nft's reason, without an address", err)
	}
	close(release)
	<-counted
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("the set folder after it = %v, %v; want no script left", left, err)
	}
}

// The sets of what is exempt are there only with something in them, each with the addresses of its own family.
func TestWhatIsExemptHasASetOfItsFamily(t *testing.T) {
	script := pinholeScript(link.PinholesReplace, link.PinholeChange{Interfaces: []string{"lan0"}, Monitor: link.Everyone(),
		ExemptTo: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/16"), netip.MustParsePrefix("10.8.1.0/24")}, ExemptFrom: []netip.Prefix{netip.MustParsePrefix("2001:db8::9/128")}}, "7")
	if strings.LastIndex(script, "@exempt_") > strings.Index(script, " log ") {
		t.Errorf("what is exempt is logged as denied:\n%s", script)
	}
	for part, want := range map[string]bool{
		"set exempt_to_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.8.0.0/16, 10.8.1.0/24 }; }": true,
		"ip daddr @exempt_to_v4 ": true, "ip6 saddr @exempt_from_v6 ": true, "exempt_to_v6": false, "exempt_from_v4": false,
	} {
		if strings.Contains(script, part) != want {
			t.Errorf("%q in the script: want %v:\n%s", part, want, script)
		}
	}
}

// An interface's networks are those of its own addresses: nothing behind a router there, and none for an interface that is not there.
func TestTheNetworksOfAnInterface(t *testing.T) {
	if got := networksOf([]string{"not-there", "lo"}); !slices.Contains(got, netip.MustParsePrefix("127.0.0.0/8")) || slices.ContainsFunc(got, func(p netip.Prefix) bool { return !p.Addr().IsLoopback() }) {
		t.Errorf("the networks of lo are %v; want 127.0.0.0/8 and maybe ::1/128", got)
	}
}

// Enforce rejects in a chain of its own, which the platform can empty to suspend it, and rejects without a group to log to as well.
func TestEnforceRejectsInAChainOfItsOwn(t *testing.T) {
	for _, group := range []string{"7", ""} {
		script := pinholeScript(link.PinholesReplace, link.PinholeChange{Interfaces: []string{"lan0"}, Enforce: link.Everyone()}, group)
		_, enforce, ok := strings.Cut(script, "chain enforce {")
		enforce, forward, _ := strings.Cut(enforce, "}")
		if !ok || !strings.Contains(enforce, "reject with tcp reset") || strings.Contains(forward, "reject") || strings.Contains(forward, " log ") || !strings.Contains(forward, "0x80000000 != 0 ip saddr @enforce_v4 jump enforce") || !strings.Contains(forward, "0x80000000 != 0 ip6 saddr @enforce_v6 jump enforce") ||
			strings.Contains(enforce, ` log group 7 prefix "pfB block pfb_zta destination 177400702"`) != (group != "") || strings.Contains(enforce, " log ") != (group != "") {
			t.Errorf("with group %q:\n%s", group, script)
		}
	}
	for _, monitor := range [][]netip.Prefix{link.Everyone(), nil} {
		if script := pinholeScript(link.PinholesReplace, link.PinholeChange{Interfaces: []string{"lan0"}, Monitor: monitor}, "7"); strings.Contains(script, "enforce") || strings.Contains(script, "reject") {
			t.Errorf("without Enforce:\n%s", script)
		}
	}
}

// Monitor logs to the group whose packets the Outpost reads. Without one there is nothing to log to, and the tagging stays.
func TestMonitorLogsToTheGroupThatIsRead(t *testing.T) {
	for _, c := range []struct {
		monitor []netip.Prefix
		group   string
		logs    bool
	}{{link.Everyone(), "7", true}, {link.Everyone(), "", false}, {nil, "7", false}} {
		script := pinholeScript(link.PinholesReplace, link.PinholeChange{Interfaces: []string{"lan0"}, Monitor: c.monitor}, c.group)
		if strings.Contains(script, " log ") != c.logs || c.logs && !strings.Contains(script, ` log group 7 prefix "pfB match pfb_zta destination 177400701"`) || !strings.Contains(script, "| 0x80000000") {
			t.Errorf("monitor %v with group %q; want logging %v:\n%s", c.monitor, c.group, c.logs, script)
		}
	}
}

// Group Policies give clients modes and exempt destinations of their own: a rule is there for a family only when both sides have it.
func TestClientsHaveModesAndExemptionsOfTheirOwn(t *testing.T) {
	networks := func(all ...string) (parsed []netip.Prefix) {
		for _, n := range all {
			parsed = append(parsed, netip.MustParsePrefix(n))
		}
		return parsed
	}
	script := pinholeScript(link.PinholesReplace, link.PinholeChange{Interfaces: []string{"lan0"}, Monitor: networks("10.0.1.0/24"), Enforce: networks("2001:db8:2::/64"),
		Exempt: []link.PinholeExemption{{From: networks("10.0.2.0/25", "2001:db8:3::/64"), To: networks("192.0.2.0/24")}, {From: networks("10.0.1.8/32"), To: networks("198.51.100.0/24")}}}, "7")
	for part, want := range map[string]bool{
		"ip saddr @exempt_from_0_v4 ip daddr @exempt_to_0_v4 meta mark set": true, "ip saddr @exempt_from_1_v4 ip daddr @exempt_to_1_v4 meta mark set": true,
		"set exempt_from_1_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.1.8/32 }; }": true, "ip6 daddr @exempt_to_0_v6": false,
		"ip saddr @monitor_v4 log group 7 ": true, "ip6 saddr @monitor_v6": false, "ip6 saddr @enforce_v6 jump enforce": true, "ip saddr @enforce_v4": false,
	} {
		if strings.Contains(script, part) != want {
			t.Errorf("%q in the script: want %v:\n%s", part, want, script)
		}
	}
	if enforce, monitor := strings.Index(script, "jump enforce"), strings.Index(script, "@monitor_v4 log"); enforce > strings.Index(script, "syn return") || enforce > monitor {
		t.Errorf("a late packet is not rejected, or Monitor comes first:\n%s", script)
	}
}

// The clients of a Group Policy that share have a set of what is open to all of them, by family. A patch changes that set alone, and what
// is open to one client stays in the set of the pairs.
func TestClientsThatShareHaveASetOfDestinations(t *testing.T) {
	open := []link.Pinhole{{Shared: "0a1b2c3d", Destination: netip.MustParseAddr("192.0.2.1"), Seconds: 60}, {Shared: "0a1b2c3d", Destination: netip.MustParseAddr("2001:db8:1::1"), Seconds: 90},
		{Client: netip.MustParseAddr("10.0.2.9"), Destination: netip.MustParseAddr("192.0.2.1"), Seconds: 60}}
	script := pinholeScript(link.PinholesReplace, link.PinholeChange{Interfaces: []string{"lan0"}, Monitor: link.Everyone(), Open: open,
		Shared: []link.PinholeShare{{ID: "0a1b2c3d", From: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")}}}}, "7")
	for part, want := range map[string]bool{
		"set shared_from_0a1b2c3d_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.2.0/24 }; }": true,
		"set shared_to_0a1b2c3d_v4 { type ipv4_addr; flags timeout; }":                                            true, "set shared_to_0a1b2c3d_v6 { type ipv6_addr; flags timeout; }": true,
		"ip saddr @shared_from_0a1b2c3d_v4 ip daddr @shared_to_0a1b2c3d_v4 meta mark set": true, "ip6 daddr @shared_to_0a1b2c3d_v6": false,
		"add element inet pfb_zta shared_to_0a1b2c3d_v4 { 192.0.2.1 timeout 60s }\n": true, "add element inet pfb_zta shared_to_0a1b2c3d_v6 { 2001:db8:1::1 timeout 90s }\n": true,
		"add element inet pfb_zta open_v4 { 10.0.2.9 . 192.0.2.1 timeout 60s }\n": true,
	} {
		if strings.Contains(script, part) != want {
			t.Errorf("%q in the script: want %v:\n%s", part, want, script)
		}
	}
	if strings.LastIndex(script, "@shared_") > strings.Index(script, " log ") {
		t.Errorf("what is open is logged as denied:\n%s", script)
	}
	want := "add element inet pfb_zta shared_to_0a1b2c3d_v4 { 192.0.2.1 timeout 1h, 192.0.2.2 timeout 1h }\ndelete element inet pfb_zta shared_to_0a1b2c3d_v4 { 192.0.2.1, 192.0.2.2 }\n" +
		"add element inet pfb_zta shared_to_0a1b2c3d_v4 { 192.0.2.2 timeout 60s }\n"
	if got := pinholeScript(link.PinholesPatch, link.PinholeChange{Close: open[:1], Open: []link.Pinhole{{Shared: "0a1b2c3d", Destination: netip.MustParseAddr("192.0.2.2"), Seconds: 60}}}, "7"); got != want {
		t.Errorf("the patch is\n%s; want\n%s", got, want)
	}
}
