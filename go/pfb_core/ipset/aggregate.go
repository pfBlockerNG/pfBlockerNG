package ipset

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Canonical is pfb_canonical_alias_set: the concatenated member text without empty and "#" rows, deduplicated, in byte order.
func Canonical(content string) []string {
	rows := make([]string, 0, strings.Count(content, "\n")+1)
	eachLine(content, func(l string) {
		if l != "" && l[0] != '#' {
			rows = append(rows, l)
		}
	})
	slices.Sort(rows)
	return slices.Compact(rows)
}

// aggregateV6 is the IPv6 rows of a script's list as the fewest networks, read and spelled as Core publishes them. A row that is no
// IPv6 network, or one the address guard refuses, stays as it is after the networks: merged, it would take others along.
func aggregateV6(members string) []string {
	var nets []netip.Prefix
	var kept []string
	eachLine(members, func(line string) {
		row := strings.TrimSpace(line)
		if row == "" || row[0] == '#' {
			return
		}
		if p, err := apply.Network(row, "ipv6"); err == nil {
			nets = append(nets, p)
		} else {
			kept = append(kept, line)
		}
	})
	var rows []string
	for _, p := range Merge(nets) {
		rows = append(rows, apply.Spell(p))
	}
	return append(rows, kept...)
}

// Merge is the fewest networks that hold exactly the addresses of nets, by address. nets are of one family and without host bits.
// Their slice is overwritten: the result is the start of it.
func Merge(nets []netip.Prefix) []netip.Prefix {
	slices.SortFunc(nets, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	out := nets[:0]
	for _, p := range nets {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) { // the wider of two that start together came first
			continue
		}
		for n := len(out); n > 0 && p.Bits() > 0 && out[n-1].Bits() == p.Bits(); n-- { // two halves are their whole
			whole := netip.PrefixFrom(out[n-1].Addr(), p.Bits()-1)
			if !whole.Contains(p.Addr()) {
				break
			}
			p, out = whole, out[:n-1]
		}
		out = append(out, p)
	}
	return out
}

// AggregateMixed aggregates the IPv4 rows of members, then the IPv6 ones.
func AggregateMixed(members string) []string {
	var v4, v6 strings.Builder
	eachLine(members, func(line string) {
		b := &v4
		if looksV6(line) {
			b = &v6
		}
		b.WriteString(line)
		b.WriteByte('\n')
	})
	return append(CIDRAggregate(v4.String()), aggregateV6(v6.String())...)
}

// looksV6 reports whether a row's first field has two colons and no "." before them; an IPv4 address with a port has not.
func looksV6(row string) bool {
	head, rest, ok := strings.Cut(field1(row), ":")
	return ok && strings.Contains(rest, ":") && !strings.Contains(head, ".")
}

// UnionOut is one Uber union. Kept names the members that were unioned and Aggregate is the aggregate file. Before is the row
// count of the deduplicated union before any CIDR collapse.
type UnionOut struct {
	Kept, Aggregate []string
	Before          int
}

// Union is pfb_aggregate_member_list and the aggregate verb. members are the member files of one class folder, named by alias,
// in any order. Union keeps those of family, in byte order of name, drops any holding only the placeholder (v4 spelling,
// "::"-prefixed for v6) or comments (an empty one stays), and unions the rest. collapsed is CIDR Aggregation: on, the union is
// the rows deduplicated; off, v4 goes through iprange and v6 stays deduplicated rows. The publication merges what is left (Merge).
func Union(family Family, collapsed bool, placeholder string, members []Feed) UnionOut {
	if family == V6 && placeholder != "" {
		placeholder = "::" + placeholder
	}
	var out UnionOut
	var rows []string
	for _, m := range familyFeeds(family, members) {
		if placeholder != "" && placeholderOnly(m.Text, placeholder) {
			continue
		}
		out.Kept = append(out.Kept, m.Name)
		eachLine(m.Text, func(l string) { rows = append(rows, l) })
	}
	rows = sortUniq(rows)
	out.Before = len(rows)
	switch {
	case len(rows) == 0:
	case family == V6 || collapsed:
		out.Aggregate = rows
	default:
		out.Aggregate = CIDRAggregate(strings.Join(rows, "\n"))
	}
	return out
}

// placeholderOnly reports whether every row of text that is not a comment is the placeholder, in either spelling. A text with no
// row at all is not.
func placeholderOnly(text, placeholder string) bool {
	bare := strings.TrimPrefix(placeholder, "::")
	spellings := []string{placeholder, bare}
	if bare == placeholder {
		spellings[1] = "::" + bare
	}
	rows := 0
	for _, l := range textRows(text) {
		if l == "" {
			continue
		}
		rows++
		if t := strings.Trim(l, " \t\n\r\x00\x0b"); t != "" && t[0] != '#' && !slices.Contains(spellings, t) {
			return false
		}
	}
	return rows > 0
}

// familyFeeds is the feeds named for family, in byte order of name.
func familyFeeds(family Family, feeds []Feed) []Feed {
	var out []Feed
	for _, f := range feeds {
		if strings.HasSuffix(f.Name, "_"+string(family)) {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b Feed) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// DNSBLIPOut is the DNSBLIP file of one family: Content is its raw text and Sources the names concatenated into it.
type DNSBLIPOut struct {
	Content string
	Sources []string
}

// DNSBLIP is the DNSBLIP assembly: the files of family concatenated in byte order of name with no record terminator added, or
// the placeholder row ("::"-prefixed for v6) when there is none. placeholder is the v4 spelling.
func DNSBLIP(family Family, placeholder string, files []Feed) DNSBLIPOut {
	var out DNSBLIPOut
	var b strings.Builder
	for _, f := range familyFeeds(family, files) {
		out.Sources = append(out.Sources, f.Name)
		b.WriteString(f.Text)
	}
	if out.Content = b.String(); out.Sources == nil {
		if family == V6 {
			placeholder = "::" + placeholder
		}
		out.Content = placeholder + "\n"
	}
	return out
}
