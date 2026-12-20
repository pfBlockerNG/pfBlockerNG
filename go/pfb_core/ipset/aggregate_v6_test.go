package ipset

import (
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// CIDR Aggregation of IPv6 (issue #5130): the fewest networks that hold exactly the addresses of the rows.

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
		p := NewPipeline(PipelineConfig{Settings: Settings{Agg: true}, Feeds: []PipelineFeed{{Name: "A_v6", Alias: "A", Text: tc.text}}})
		deny := p.Pass([]string{"A_v6"}, nil).Deny
		if got := strings.Join(deny[0].Lines, " "); got != tc.want {
			t.Errorf("%s: %q became %q, want %q", tc.name, tc.text, got, tc.want)
		}
	}
}

// WHEN CIDR Aggregation is on THEN every IPv6 Deny list holds exactly the addresses it holds with it off, in the fewest networks,
// whatever De-Duplication and suppression did, and the closing check finds what it finds without it.
func TestIPv6AggregationChangesNoListsAddresses(t *testing.T) {
	w := cells{"2001:db8::", 128}
	scopes := []Scope{{Ingress: true}, {Egress: true}, {Ingress: true, Egress: true}, {Group: "1"}}
	fewer, suppressed := 0, 0
	for seed := range uint64(400) {
		rng := rand.New(rand.NewPCG(seed, 5130))
		var names []string
		var feeds []PipelineFeed
		for f := range 4 {
			var text string
			for range rng.IntN(25) {
				up := min(rng.IntN(cellBits), rng.IntN(cellBits))
				p := w.net(rng.IntN(1<<cellBits), up)
				text += strings.TrimSuffix(p.String(), "/128") + "\n"
			}
			name := fmt.Sprintf("F%d_v6", f)
			names = append(names, name)
			feeds = append(feeds, PipelineFeed{Name: name, Alias: fmt.Sprint(f), Text: text, NoSuppress: rng.IntN(3) == 0, Scope: scopes[rng.IntN(len(scopes))]})
		}
		var holes string
		for range rng.IntN(4) {
			holes += w.net(rng.IntN(1<<cellBits), rng.IntN(3)).String() + "\n"
		}
		run := func(agg bool) PassOut {
			cfg := PipelineConfig{Settings: Settings{Agg: agg, Dup: seed%4 != 0, Supp: true}, SuppV6: &holes, Feeds: feeds}
			p := NewPipeline(cfg)
			p.Pass(names, nil)
			// a later pass of the saved state, with one changed feed, gives the same lists
			return ResumePipeline(cfg, p.State()).Pass(names[:1], nil)
		}
		off, on := run(false), run(true)
		if !reflect.DeepEqual(on.Closing, off.Closing) {
			t.Fatalf("seed %d: closing check %+v, without CIDR Aggregation %+v", seed, on.Closing, off.Closing)
		}
		for i := range off.Deny {
			plain := make([]string, len(off.Deny[i].Lines))
			for j, r := range off.Deny[i].Lines {
				plain[j] = strings.TrimSuffix(r, "/128")
			}
			want, got := w.held(t, plain), w.held(t, on.Deny[i].Lines)
			if got != want {
				t.Fatalf("seed %d: %s holds %q, without CIDR Aggregation %q", seed, names[i], on.Deny[i].Lines, plain)
			}
			if n := least(want[:]); len(on.Deny[i].Lines) != n {
				t.Fatalf("seed %d: %s has the %d rows %q, want %d", seed, names[i], len(on.Deny[i].Lines), on.Deny[i].Lines, n)
			}
			if c := on.Canonical[fmt.Sprintf("%d_v6", i)]; !slices.Equal(c, sortUniq(on.Deny[i].Lines)) {
				t.Fatalf("seed %d: %s is published as %q, its list is %q", seed, names[i], c, on.Deny[i].Lines)
			}
			if len(on.Deny[i].Lines) < len(plain) {
				fewer++
			}
		}
		if holes != "" {
			suppressed++
		}
	}
	if fewer < 200 || suppressed < 100 {
		t.Errorf("%d lists got shorter and %d runs suppressed: the inputs test nothing", fewer, suppressed)
	}
}

// GIVEN an IPv6 feed with the two halves of a network that a custom list, which is never suppressed, holds whole
// WHEN an address of it is suppressed, with De-Duplication and CIDR Aggregation on
// THEN the custom list still blocks the address: merging the halves first would let the feed stand in for the custom list, and the
// suppression then open the address.
func TestIPv6AggregationLeavesACustomListsAddressBlocked(t *testing.T) {
	holes := "2001:db8::1/128\n"
	p := NewPipeline(PipelineConfig{Settings: Settings{Dup: true, Agg: true, Supp: true}, SuppV6: &holes, Feeds: []PipelineFeed{
		{Name: "A_v6", Alias: "A", Text: "2001:db8::/127\n2001:db8::2/127\n2001:db8::4/127\n2001:db8::6/127\n"},
		{Name: "C_custom_v6", Alias: "C", Text: "2001:db8::/126\n", NoSuppress: true}}})
	got := p.Pass([]string{"A_v6", "C_custom_v6"}, nil).Canonical
	for alias, want := range map[string][]string{"A_v6": {"2001:db8::", "2001:db8::2/127", "2001:db8::4/126"}, "C_v6": {"2001:db8::/126"}} {
		if !slices.Equal(got[alias], want) {
			t.Errorf("%s = %q, want %q", alias, got[alias], want)
		}
	}
}
