//go:build linux

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A punched prefix becomes exactly itself minus the address: one prefix of each longer length, all inside it, none holding
// the address, no two overlapping. Their sizes then add up to all of the prefix but one address.
func TestAPunchedPrefixCoversExactlyTheRest(t *testing.T) {
	for _, c := range []struct{ prefix, address string }{
		{"0.0.0.0/0", "0.0.0.0"},
		{"0.0.0.0/0", "255.255.255.255"},
		{"0.0.0.0/0", "192.0.2.7"},
		{"192.0.2.0/24", "192.0.2.0"},
		{"192.0.2.0/24", "192.0.2.255"},
		{"192.0.2.0/24", "192.0.2.128"},
		{"192.0.2.6/31", "192.0.2.6"},
		{"192.0.2.6/31", "192.0.2.7"},
		{"2000::/3", "2001:db8::1"},
		{"2001:db8::/32", "2001:db8::"},
		{"2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::2/127", "2001:db8::3"},
	} {
		whole, address := netip.MustParsePrefix(c.prefix), netip.MustParseAddr(c.address)
		ms, err := members(body(punch([]string{c.prefix}, address)), map[bool]string{true: "v4", false: "v6"}[address.Is4()], false)
		if err != nil {
			t.Errorf("%s without %s is not canonical: %v", c.prefix, c.address, err)
			continue
		}
		var rest []netip.Prefix
		var lengths []int
		for _, m := range ms[0] {
			p, err := netip.ParsePrefix(m)
			if err != nil {
				p = netip.PrefixFrom(netip.MustParseAddr(m), address.BitLen())
			}
			if !whole.Contains(p.Addr()) || p.Contains(address) || slices.ContainsFunc(rest, p.Overlaps) {
				t.Errorf("%s without %s holds %s, which is outside it, holds the address or overlaps another: %q", c.prefix, c.address, m, ms[0])
			}
			rest, lengths = append(rest, p), append(lengths, p.Bits())
		}
		slices.Sort(lengths)
		var want []int
		for bits := whole.Bits() + 1; bits <= address.BitLen(); bits++ {
			want = append(want, bits)
		}
		if !slices.Equal(lengths, want) {
			t.Errorf("%s without %s has prefixes of lengths %v; want one of each of %v", c.prefix, c.address, lengths, want)
		}
	}
}

// The platform holding the set lock for the whole bound of a request makes the job busy, exit 75, with nothing changed. The
// clock is the bubble's: it moves once the job sleeps.
func TestAnIPHoleJobThatCannotHaveTheSetLockInTimeIsBusy(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.7\n")
	holdLock(t, dir)
	s, nft := newTestServer(t, dir)
	synctest.Test(t, func(t *testing.T) {
		exit, err := s.ipHole(link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}}, 3)
		if exit != 75 || err == nil || !strings.Contains(err.Error(), "the set lock") {
			t.Errorf("the punch = %d, %v; want exit 75 naming the set lock", exit, err)
		}
	})
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.7\n" || len(nft.ran()) > 0 {
		t.Errorf("the file = %q, nft ran %q; want nothing changed", got, nft.ran())
	}
}

// A set lock that cannot be opened and a set file that cannot be read are failures, which Core does not try again as busy,
// nor takes for a table with no set file.
func TestAnIPHoleJobThatCannotReadItsFilesFails(t *testing.T) {
	for _, inTheWay := range []string{"lock", "pfB_Abuse_v4"} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, inTheWay), 0o755); err != nil { // a folder in the file's place
			t.Fatal(err)
		}
		s, nft := newTestServer(t, dir)
		if exit, err := s.ipHole(link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}}, 3); exit != 1 || err == nil {
			t.Errorf("the punch with a folder as %s = %d, %v; want exit 1 and why", inTheWay, exit, err)
		}
		if got := nft.ran(); len(got) > 0 {
			t.Errorf("the punch with a folder as %s ran nft: %q", inTheWay, got)
		}
	}
}
