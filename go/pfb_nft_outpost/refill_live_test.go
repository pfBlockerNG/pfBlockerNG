//go:build linux

package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// hosts is a list of n single addresses from first on, every other one, so that none is next to another.
func hosts(first string, n int) string {
	var b strings.Builder
	for a := netip.MustParseAddr(first); n > 0; n-- {
		fmt.Fprintln(&b, a)
		a = a.Next().Next()
	}
	return b.String()
}

// liveRefill refills sets of the kernel with every kind of list: part of TestLiveNftables, in its network namespace. A refill
// names its set alone and runs no nft program, which reads every other set of the table first (#5115).
func liveRefill(t *testing.T, nftPath string) {
	t.Helper()
	nftRun(t, nftPath, `table inet refill {
	set pfB_A_v4 { type ipv4_addr; flags interval; auto-merge; }
	set pfB_A_v6 { type ipv6_addr; flags interval; auto-merge; }
	set pfB_Big_v4 { type ipv4_addr; flags interval; auto-merge; }
	set pfB_Full_v4 { type ipv4_addr; size 1500; flags interval; auto-merge; }
}
`)
	defer nftRun(t, nftPath, "delete table inet refill\n")
	dir, program := t.TempDir(), runNft(nftPath)
	s := newServer(dir, "inet refill", 0, func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if slices.Contains(args, "-f") {
			t.Errorf("a refill ran nft %q", args)
		}
		return program(ctx, stdin, args...)
	}, t.Logf)
	holds := func(when, set string, want []string) {
		t.Helper()
		if got := kernel(t, nftPath, "refill", set); !slices.Equal(got, want) {
			t.Errorf("%s: the kernel's %s = %.300q; want %.300q", when, set, got, want)
		}
	}

	for _, c := range []struct {
		name, set, body string
		want            []string // each entry that no other covers, by address; entries next to each other stay separate
	}{
		{"hosts and networks", "pfB_A_v4", "10.0.0.0/8\n192.0.2.7\n198.51.100.0/24\n", []string{"10.0.0.0/8", "192.0.2.7", "198.51.100.0/24"}},
		{"entries next to each other", "pfB_A_v4", "10.0.0.0/25\n10.0.0.128/25\n192.0.2.6\n192.0.2.7\n", []string{"10.0.0.0/25", "10.0.0.128/25", "192.0.2.6", "192.0.2.7"}},
		{"entries inside others", "pfB_A_v4", "10.0.0.0/16\n10.0.0.0/8\n10.0.0.1\n10.255.255.255\n192.0.2.0/24\n192.0.2.0/25\n192.0.3.0\n",
			[]string{"10.0.0.0/8", "192.0.2.0/24", "192.0.3.0"}},
		{"no entry", "pfB_A_v4", "", []string{}},
		{"the first and the last address", "pfB_A_v4", "0.0.0.0\n255.255.255.255\n", []string{"0.0.0.0", "255.255.255.255"}},
		{"the last network", "pfB_A_v4", "192.0.2.7\n255.255.255.0/24\n", []string{"192.0.2.7", "255.255.255.0/24"}},
		{"every address", "pfB_A_v4", "0.0.0.0/0\n192.0.2.7\n255.255.255.255\n", []string{"0.0.0.0/0"}},
		{"IPv6 hosts and networks", "pfB_A_v6", "2001:db8:1::7\n2001:db8::/64\n2001:db8::1\nfe80::/10\n", []string{"2001:db8::/64", "2001:db8:1::7", "fe80::/10"}},
		{"IPv6 entries next to each other", "pfB_A_v6", "2001:db8::\n2001:db8::1\n", []string{"2001:db8::", "2001:db8::1"}},
		{"the first and the last IPv6 address", "pfB_A_v6", "::\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n",
			[]string{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"every IPv6 address", "pfB_A_v6", "2001:db8::1\n::/0\n", []string{"::/0"}},
		{"no IPv6 entry", "pfB_A_v6", "", []string{}},
	} {
		if err := s.load(t.Context(), c.set, []byte(c.body), false); err != nil {
			t.Errorf("%s: the refill = %v", c.name, err)
		}
		holds(c.name, c.set, c.want)
		if got, _ := fileOf(t, dir, c.set); got != c.body {
			t.Errorf("%s: the file = %q; want the list as it came, %q", c.name, got, c.body)
		}
	}

	// a small list beside a large one: each set has its own list alone
	big := hosts("10.0.0.0", 100_000)
	for set, body := range map[string]string{"pfB_Big_v4": big, "pfB_A_v4": "192.0.2.7\n"} {
		if err := s.load(t.Context(), set, []byte(body), false); err != nil {
			t.Fatalf("the refill of %s = %v", set, err)
		}
	}
	holds("beside a large list", "pfB_A_v4", []string{"192.0.2.7"})
	holds("the large list", "pfB_Big_v4", strings.Fields(big))

	// a list the kernel refuses past its first entries, as the set is full, changes nothing
	if err := s.load(t.Context(), "pfB_Full_v4", []byte("192.0.2.7\n"), false); err != nil {
		t.Fatalf("the refill of pfB_Full_v4 = %v", err)
	}
	if err := s.load(t.Context(), "pfB_Full_v4", []byte(hosts("10.0.0.0", 2500)), false); err == nil {
		t.Error("a list longer than its set was loaded")
	}
	holds("after a refused refill", "pfB_Full_v4", []string{"192.0.2.7"})
	if got, _ := fileOf(t, dir, "pfB_Full_v4"); got != "192.0.2.7\n" {
		t.Errorf("the file after a refused refill = %.100q; want the old list", got)
	}

	// a set the kernel does not hold is a refill that ended well, however many errors the kernel answers a long list with
	gone := hosts("10.0.0.0", 600_000)
	if err := s.load(t.Context(), "pfB_Gone_v4", []byte(gone), false); err != nil {
		t.Errorf("the refill of a set that does not exist = %v", err)
	}
	if got, _ := fileOf(t, dir, "pfB_Gone_v4"); got != gone {
		t.Errorf("the file of a set that does not exist has %d bytes; want the list, %d", len(got), len(gone))
	}
}
