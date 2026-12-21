package ipset

import (
	"math/big"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

// The merge of IPv6 networks (issue #5130): the fewest that hold exactly the addresses of the given ones.

// cells is a window of 64 equal networks of /bits, from base on, small enough to check each of them without the set algebra.
type cells struct {
	base string
	bits int
}

const cellBits = 6 // 1<<cellBits cells

// windows are at both ends of the address space, among the IPv4-mapped addresses and at a few widths between.
var windows = []cells{{"2001:db8::", 128}, {"2001:db8::", 64}, {"2001:db8::", 38}, {"::ffff:1.2.3.0", 128}, {"::fffe:0:0", 101},
	{"::", 128}, {"::", 6}, {"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffc0", 128}, {"fc00::", 12}}

// net is the network of 1<<up cells that cell i is in.
func (w cells) net(i, up int) netip.Prefix {
	base := netip.MustParseAddr(w.base).As16()
	n := new(big.Int).SetBytes(base[:])
	n.Add(n, new(big.Int).Lsh(big.NewInt(int64(i>>up<<up)), uint(128-w.bits)))
	var b [16]byte
	n.FillBytes(b[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), w.bits-up)
}

// held is the cells that nets, each a network of the window, hold.
func (w cells) held(t *testing.T, nets []netip.Prefix) (held [1 << cellBits]bool) {
	t.Helper()
	index := map[netip.Prefix][2]int{}
	for up := 0; up <= cellBits; up++ {
		for i := 0; i < 1<<cellBits; i += 1 << up {
			index[w.net(i, up)] = [2]int{i, up}
		}
	}
	for _, p := range nets {
		n, ok := index[p]
		if !ok {
			t.Fatalf("%v: %v is not a network of the window", w, p)
		}
		for i := n[0]; i < n[0]+1<<n[1]; i++ {
			held[i] = true
		}
	}
	return held
}

// least is the fewest networks that hold exactly the cells held.
func least(held []bool) int {
	if !slices.Contains(held, true) {
		return 0
	}
	if !slices.Contains(held, false) {
		return 1
	}
	half := len(held) / 2
	return least(held[:half]) + least(held[half:])
}

// WHEN random IPv6 networks, overlapping and repeated, are merged THEN the result holds exactly their addresses in the fewest
// networks, and merging it again changes nothing.
func TestIPv6MergeIsExactAndLeast(t *testing.T) {
	merged := 0
	for wi, w := range windows {
		for seed := range uint64(150) {
			rng := rand.New(rand.NewPCG(seed, uint64(wi)))
			var nets []netip.Prefix
			for range 1 + rng.IntN(40) {
				up := min(rng.IntN(cellBits+1), rng.IntN(cellBits+1))
				nets = append(nets, w.net(rng.IntN(1<<cellBits), up))
			}
			want := w.held(t, nets)
			got := Merge(slices.Clone(nets))
			if held := w.held(t, got); held != want {
				t.Fatalf("%v seed %d: %v became %v, which holds other addresses", w, seed, nets, got)
			}
			if n := least(want[:]); len(got) != n {
				t.Fatalf("%v seed %d: %v became the %d networks %v, want %d", w, seed, nets, len(got), got, n)
			}
			if again := Merge(slices.Clone(got)); !slices.Equal(again, got) {
				t.Fatalf("%v seed %d: merged twice %v, once %v", w, seed, again, got)
			}
			if len(got) < len(nets) {
				merged++
			}
		}
	}
	if merged < 500 {
		t.Errorf("only %d inputs had anything to merge", merged)
	}
}
