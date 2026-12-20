package ipset

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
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

// Aggregate is the rows of members as the fewest networks of family that hold exactly the same addresses.
func Aggregate(family Family, members string) []string {
	if family == V6 {
		return aggregateV6(members)
	}
	return CIDRAggregate(members)
}

// aggregateV6 reads a row as the suppression does (v6Range) and spells a network as Core publishes it (apply.Member). Two kinds
// of row stay as they are, after the networks, for the publication to refuse and report: one that is no IPv6 network, and one
// that starts at ::, which is never published, so a network merged with it would be lost too.
func aggregateV6(members string) []string {
	var nets []netip.Prefix
	var kept []string
	eachLine(members, func(line string) {
		switch r, bits, entry, valid := v6Range(line); {
		case !valid, entry && r.lo == netip.IPv6Unspecified():
			kept = append(kept, line)
		case entry:
			nets = append(nets, netip.PrefixFrom(r.lo, bits))
		}
	})
	return append(v6Rows(Merge(nets)), kept...)
}

// Merge is the fewest networks that hold exactly the addresses of nets, by address. nets are of one family and without host bits;
// their order is lost.
func Merge(nets []netip.Prefix) []netip.Prefix {
	slices.SortFunc(nets, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	out := nets[:0]
	for _, p := range nets {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) { // the wider of two that start together came first
			continue
		}
		for n := len(out); n > 0 && p.Bits() > 0 && out[n-1].Bits() == p.Bits(); n-- { // two halves are their whole
			whole := netip.PrefixFrom(out[n-1].Addr(), p.Bits()-1)
			if whole.Masked() != whole || !whole.Contains(p.Addr()) {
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
// "::"-prefixed for v6) or comments (an empty one stays), and unions the rest. v6 is always aggregated. collapsed is CIDR
// Aggregation, with which the caller aggregates what it publishes: on, the v4 union is the rows deduplicated; off, it is aggregated.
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
	case family == V4 && collapsed:
		out.Aggregate = rows
	default:
		out.Aggregate = Aggregate(family, strings.Join(rows, "\n"))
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
