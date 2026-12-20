package ipset

import (
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// The aggregation of IPv6 (issue #5130): the fewest networks that hold exactly the addresses of the rows.

// cells is a window of 64 equal networks of /bits, from base on, small enough to check each of them without the set algebra.
type cells struct {
	base string
	bits int
}

const cellBits = 6 // 1<<cellBits cells

// windows reach every width, the IPv4-mapped addresses and both ends of the address space.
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

// held is the cells the rows hold. Each row must be one network of the window, in the spelling Core publishes.
func (w cells) held(t *testing.T, rows []string) (held [1 << cellBits]bool) {
	t.Helper()
	index := map[string][2]int{}
	for up := 0; up <= cellBits; up++ {
		for i := 0; i < 1<<cellBits; i += 1 << up {
			index[w.net(i, up).String()] = [2]int{i, up}
		}
	}
	for _, r := range rows {
		key := r
		if !strings.Contains(r, "/") {
			key += "/128"
		}
		n, ok := index[key]
		if m, err := apply.Member(r, "ipv6"); !ok || err != nil || m != r {
			t.Fatalf("%v: row %q is not a network of the window as Core publishes it (%q, %v)", w, r, m, err)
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

// spell writes a network as a feed may: host bits set, upper case, every group written out, a host bare or as /128.
func spell(rng *rand.Rand, p netip.Prefix, w cells) string {
	a := p.Addr()
	if p.Bits() < 128 && rng.IntN(2) == 0 {
		b := a.As16()
		b[15] |= byte(rng.IntN(1 << min(8, 128-p.Bits())))
		a = netip.AddrFrom16(b)
	}
	s := a.String()
	if !a.Is4In6() {
		s = []string{s, strings.ToUpper(s), a.StringExpanded()}[rng.IntN(3)]
	}
	if p.Bits() == 128 && rng.IntN(2) == 0 {
		return s
	}
	return fmt.Sprintf("%s/%d", s, p.Bits())
}

// WHEN random IPv6 rows, overlapping, repeated and in any spelling, are aggregated THEN the result holds exactly their addresses
// in the fewest networks, each in Core's spelling, and aggregating it again changes nothing.
func TestIPv6AggregationIsExactAndLeast(t *testing.T) {
	merged := 0
	for wi, w := range windows {
		for seed := range uint64(150) {
			rng := rand.New(rand.NewPCG(seed, uint64(wi)))
			var want [1 << cellBits]bool
			var rows []string
			for range 1 + rng.IntN(40) {
				up := min(rng.IntN(cellBits+1), rng.IntN(cellBits+1))
				i := rng.IntN(1<<cellBits) >> up << up
				if w.base == "::" && i == 0 {
					continue // a network that starts at :: is TestIPv6RowsThatCannotMergeStay's
				}
				rows = append(rows, spell(rng, w.net(i, up), w))
				for c := i; c < i+1<<up; c++ {
					want[c] = true
				}
			}
			got := Union(V6, false, "", []Feed{{Name: "A_v6", Text: strings.Join(rows, "\n")}}).Aggregate
			if held := w.held(t, got); held != want {
				t.Fatalf("%v seed %d: %q became %q, which holds other addresses", w, seed, rows, got)
			}
			if n := least(want[:]); len(got) != n {
				t.Fatalf("%v seed %d: %q became the %d rows %q, want %d", w, seed, rows, len(got), got, n)
			}
			if again := Union(V6, true, "", []Feed{{Name: "A_v6", Text: fileOf(got)}}).Aggregate; !slices.Equal(again, got) {
				t.Fatalf("%v seed %d: aggregated twice %q, once %q", w, seed, again, got)
			}
			if len(got) < len(rows) {
				merged++
			}
		}
	}
	if merged < 500 {
		t.Errorf("only %d inputs had anything to merge", merged)
	}
}

// WHEN a row is no IPv6 network, or one Core never publishes because it starts at ::, THEN it stays as it is, for the publication
// to leave out and report, and it takes no other row with it: merged with one, that one would be left out too.
func TestIPv6RowsThatCannotMergeStay(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"no address", "2001:db8::2\nnx.invalid\n2001:db8::3\nfe80::1%em0\n2001:db8::1/129\n192.0.2.1\n", "2001:db8::2/127 nx.invalid fe80::1%em0 2001:db8::1/129 192.0.2.1"},
		{"the whole address space", "2001:db8::2\n2001:db8::1/0\n2001:db8::3\n::/0\n", "2001:db8::2/127 2001:db8::1/0 ::/0"},
		{"the neighbor of ::", "::\n::1\n::2/127\n", "::1 ::2/127 ::"},
		{"the half next to ::", "1::/3\n2000::/3\n", "2000::/3 1::/3"},
		{"blank rows and comments", "\n# c\n2001:db8::1\n", "2001:db8::1"},
		{"nothing", "", ""},
	} {
		if got := strings.Join(Aggregate(V6, tc.text), " "); got != tc.want {
			t.Errorf("%s: %q became %q, want %q", tc.name, tc.text, got, tc.want)
		}
	}
}
