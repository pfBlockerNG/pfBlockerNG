// Package customsource reads the typed content of a Custom Source (issue #6130), a feed that has text instead of an address.
package customsource

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// Kind is what a line of the text is.
type Kind int

const (
	Invalid     Kind = iota
	Address          // an address, a network or a range of the source's family
	Name             // a domain name, which is looked up
	Rule             // a line of a DNSBL source, which is matched as it is
	OtherFamily      // an address of the other family
	ASNumber         // which has an entry of its own in a group
)

// Line is one line that says something. Value is it without its comment, a name in lower case and as punycode.
type Line struct {
	Number int // counted from 1
	Kind   Kind
	Value  string
}

var asNumber = regexp.MustCompile(`^(?i:AS)?[0-9]+$`)

// Read is every line of text but the blank ones and the comments, for a source of the type kind (ipv4, ipv6 or dnsbl), or of the content that a
// DNSBL source has instead of domains: tlds or regex. A line of the last is told with its description, and whether RE2 takes it is not told here.
func Read(text, kind string) []Line {
	var out []Line
	number := 0
	cfg := dnsblConfig
	if kind == "dnsbl" {
		cfg.ABPFeed, _ = feedparse.DNSBLFeedIsABP(strings.NewReader(text), true)
	}
	for raw := range strings.SplitSeq(text, "\n") {
		number++
		value, _, _ := strings.Cut(raw, "#")
		if kind == "dnsbl" || kind == "regex" { // a # may be a part of a rule: the parser decides
			value = raw
		}
		if kind == "regex" {
			value = strings.ReplaceAll(value, "\t", " ") // no name has either, and a row cannot hold a tab
		}
		if value = strings.TrimSpace(value); value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		l := Line{Number: number, Value: value}
		switch kind {
		case "regex":
			if !strings.ContainsFunc(value, func(r rune) bool { return unicode.Is(unicode.C, r) }) {
				l.Kind = Rule
			}
		case "tlds":
			l.Kind, l.Value = tldLine(value)
		case "dnsbl":
			if !feedparse.NewDNSBLParser(cfg).Line(value + "\n").Unread {
				l.Kind = Rule
			}
		default:
			l.Kind, l.Value = ipLine(value, kind == "ipv6")
		}
		out = append(out, l)
	}
	return out
}

var dnsblConfig = feedparse.DNSBLConfig{Custom: true, DNSBLIP: true, ParseMode: feedparse.ParseStrict, ICANN: feedparse.AnyTLD}

// OneDomain reports whether l, a Rule of a DNSBL source, says no more than one domain, with or without the dot that takes in what is below it.
func (l Line) OneDomain() bool {
	if strings.HasPrefix(l.Value, "!") {
		return true
	}
	said, _, _ := strings.Cut(strings.ReplaceAll(l.Value, "\t", " "), " #")
	if len(strings.Fields(said)) != 1 || strings.ContainsAny(said, "/%^@[") {
		return false // the parser takes a name out of a hosts line or a URL, and the header of an Adblock list changes how it reads the others
	}
	read := feedparse.NewDNSBLParser(dnsblConfig).Line(l.Value + "\n")
	return !read.Address && !slices.ContainsFunc(read.Rows, func(r feedparse.DNSBLRow) bool { return r.ABP })
}

// AdblockRule is l, a Rule of a DNSBL source, as the Adblock rule that the decider is given, "" for any other line.
func (l Line) AdblockRule() string {
	if rows := feedparse.NewDNSBLParser(dnsblConfig).Line(l.Value + "\n").Rows; len(rows) == 1 && rows[0].ABP {
		return rows[0].Text
	}
	return ""
}

// HasNames reports whether the text of a source of the type kind has a domain name to look up.
func HasNames(text, kind string) bool {
	return kind != "dnsbl" && slices.ContainsFunc(Read(text, kind), func(l Line) bool { return l.Kind == Name })
}

// tldLine is a TLD as names end in it: any suffix, on the Public Suffix List or not.
func tldLine(value string) (Kind, string) {
	name, ok := feedparse.IDNToASCII(strings.Trim(value, ".\u3002\uff0e\uff61")) // the full stops that it knows
	if !ok || !feedparse.DomainOK("x."+name) || numericEnd(name) {
		return Invalid, value
	}
	return Rule, name
}

// numericEnd reports whether the last label of name is a number, as that of an IPv4 address is and that of no domain.
func numericEnd(name string) bool {
	last := name[strings.LastIndexByte(name, '.')+1:]
	return strings.Trim(last, "0123456789") == "" && last != ""
}

func ipLine(value string, ipv6 bool) (Kind, string) {
	if v6, ok := addressFamily(value); ok {
		if v6 != ipv6 {
			return OtherFamily, value
		}
		return Address, value
	}
	if asNumber.MatchString(value) {
		return ASNumber, value
	}
	name, ok := feedparse.IDNToASCII(value)
	if !ok || strings.HasPrefix(name, ".") || !feedparse.DomainOK(name) || numericEnd(name) {
		return Invalid, value
	}
	return Name, name
}

// addressFamily is whether value, an address, a network or a range, is IPv6; ok is false for anything else, a range with blanks in it
// included, of which the parser of the lists reads the first address alone. An IPv4-mapped address never
// matches a packet.
func addressFamily(value string) (v6, ok bool) {
	if p, err := netip.ParsePrefix(value); err == nil {
		return p.Addr().Is6(), !p.Addr().Is4In6()
	}
	first, last, ranged := strings.Cut(value, "-")
	from, err := netip.ParseAddr(first)
	if err != nil || from.Zone() != "" || from.Is4In6() {
		return false, false
	}
	if ranged {
		to, err := netip.ParseAddr(last)
		if err != nil || to.Zone() != "" || to.BitLen() != from.BitLen() || to.Less(from) {
			return false, false
		}
	}
	return from.Is6(), true
}
