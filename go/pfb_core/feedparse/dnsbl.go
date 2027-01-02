package feedparse

import (
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/abprule"
)

// DNSBLConfig is what the DNSBL feed parse depends on besides the feed: whether IPs in a domain feed are collected
// (dnsbl_ip), the Feed Line Parsing mode, a user list, the filter for private and reserved addresses, whether the feed is an Adblock feed
// (DNSBLFeedIsABP(), issue #4272) and the ICANN TLDs an Adblock feed's hostnames need.
type DNSBLConfig struct {
	DNSBLIP, Custom, ReservedFilter bool
	ParseMode                       ParseMode
	ABPFeed                         bool
	ICANN                           *ICANNTLDs
	ValidateConditional             func(string) bool // verifies a downloaded conditional row before counting it
}

// DNSBLRow is a row of the staged feed: a domain, or an ABP rule for the decider, verbatim but for a Unicode host.
type DNSBLRow struct {
	ABP  bool
	Text string
}

// DNSBLLine is what one feed line produced: the rows written, the IPs it added to the feed's IPv4 / IPv6 lists (before
// the feed's de-duplication), the failure records (the logged line text), the notices it logged (an IP literal decoded, an IDN
// converted, a /0 CIDR clamped), the strict-scheme skips it counts, and whether it ended the feed.
type DNSBLLine struct {
	Rows          []DNSBLRow
	IP4, IP6      []string
	Fail          []string
	Messages      []string
	SchemeSkipped int
	Stop          bool
	Unread        bool // the line gave no entry and is none of the parser's own forms, such as a comment
	Address       bool // the line is an IP address, which a setting may leave out
}

// DNSBLParser parses one DNSBL feed line by line; it carries the per-feed state (reverse format).
type DNSBLParser struct {
	cfg       DNSBLConfig
	revFormat bool
}

func NewDNSBLParser(cfg DNSBLConfig) *DNSBLParser { return &DNSBLParser{cfg: cfg} }

// Names the failure log skips: hosts-file boilerplate (true), and scraps of HTML and prose (false), which are unread content.
var dnsblSkipNames = map[string]bool{
	"broadcasthost": true, "local": true, "localhost": true, "<pre>": false, "Vault": false, "Site": false, "list": false,
	"::1": true, ":": false, "ip6-localhost": true, "ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true,
	"ip6-allrouters": true, "ip6-allhosts": true,
}

// fail is pfb_parse_fail_log(): the line field of the record, "null" for a falsy line.
func (p *DNSBLParser) fail(out *DNSBLLine, line string) {
	if phpEmpty(line) {
		line = "null"
	}
	out.Fail, out.Unread = append(out.Fail, line), true
}

// collectFeedIP is pfb_dnsbl_collect_feed_ip(): add candidate to the IPv4 or IPv6 list, judged by the family of guard.
func (p *DNSBLParser) collectFeedIP(guard, candidate string, out *DNSBLLine) bool {
	isCIDR := strings.Contains(candidate, "/")
	// IPv4-mapped IPv6 is collected as its IPv4 address; a mapped /96../128 is the IPv4 range of the remaining bits.
	if isIPAddrV6(guard) && validateIPv6(candidate) {
		addr, bits := candidate, "128"
		if isCIDR {
			addr, bits, _ = strings.Cut(candidate, "/")
		}
		if mapped, ok := ipv4FromMapped(addr); ok && phpIntval(bits) >= 96 {
			guard, candidate = mapped, mapped
			if isCIDR {
				candidate = mapped + "/" + strconv.FormatInt(phpIntval(bits)-96, 10)
			}
		}
	}
	if isIPAddrV4(guard) {
		parsed, ok, messages := sanitizeIPv4(candidate, p.cfg.Custom, "Disabled", p.cfg.ReservedFilter)
		out.Messages = append(out.Messages, messages...)
		if ok && validateIPv4(parsed) {
			out.IP4 = append(out.IP4, parsed)
			return true
		}
		return false
	}
	if isIPAddrV6(guard) {
		if !validateIPv6(candidate) {
			return false
		}
		if isCIDR { // a bare v6 stays raw; a CIDR goes through the sanitizer
			parsed, ok, messages := sanitizeIPv6(candidate, p.cfg.Custom, "Disabled", p.cfg.ReservedFilter)
			out.Messages = append(out.Messages, messages...)
			if !ok {
				return false
			}
			candidate = parsed
		} else if UnspecifiedIPv6(candidate) {
			return false // the unspecified '::', dropped as the IPv4 side drops 0.0.0.0; loopback stays (issue #4469)
		}
		out.IP6 = append(out.IP6, candidate)
		return true
	}
	return false
}

// UnspecifiedIPv6 reports a bare IPv6 address that is the unspecified '::' in any spelling ("0:0:0:0:0:0:0:0", "::0"):
// the parse collects no such address from a DNSBL feed (issue #4469). A CIDR, an IPv4 address or no address is false.
func UnspecifiedIPv6(s string) bool {
	bin, ok := inetPton6(s)
	return ok && bin == [16]byte{}
}

// Line parses one line of the feed as fgets() returns it (its line ending included): the former PHP pfb_dnsbl_parse_line().
func (p *DNSBLParser) Line(raw string) DNSBLLine {
	var out DNSBLLine
	line := scrubLine(stripBOM(raw))
	if p.cfg.Custom || strings.Contains(line, "denyallow") {
		rule := RuleWithoutComment(line)
		options := abprule.Options(rule)
		conditional := abprule.HasDenyAllow(options)
		if p.cfg.Custom || conditional {
			line = rule
		}
		if p.cfg.ValidateConditional != nil && conditional && !abprule.ValidDenyAllowOptions(options) {
			p.fail(&out, line)
			return out
		}
	}

	// An ABP anchor or hosts-line target that is itself an IP goes to the firewall alias, never to the decider. An Adblock
	// feed's IPs come only from its Adblock rules (issue #4272).
	if p.cfg.DNSBLIP && (!p.cfg.ABPFeed || isABPRuleLine(line)) {
		ip, ok := abpExtractIP(line)
		if !ok {
			p.fail(&out, line)
			return out
		}
		if ip != "" {
			if p.cfg.Custom {
				options := abprule.Options(line)
				if abprule.HasDenyAllow(options) && !abprule.ValidDenyAllowOptions(options) {
					p.fail(&out, line)
					return out
				}
			}
			if !strings.Contains(line, ip) {
				out.Messages = append(out.Messages, "\n  IP literal decoded: [ "+line+" ] -> [ "+ip+" ]")
			}
			p.collectFeedIP(strBefore(ip, "/"), ip, &out)
			out.Address = true
			return out
		}
		for _, cidr := range abpRegexIP4CIDRs(line) {
			p.collectFeedIP(strBefore(cidr, "/"), cidr, &out)
		}
	}

	line = abpHostToASCII(line, &out)

	// Any self-identifying ABP shape is staged without further change, except a '#'-led one: a banner or a generic element-hiding rule
	// the decider ignores and the store refuses (issue #4468).
	if !strings.HasPrefix(line, "#") && isABPRuleLine(line) {
		text := rowText(line)
		if p.cfg.ValidateConditional != nil && abprule.HasDenyAllow(abprule.Options(text)) && !p.cfg.ValidateConditional(text) {
			p.fail(&out, text)
			return out
		}
		out.Rows = []DNSBLRow{{ABP: true, Text: text}}
		out.Unread = strings.HasPrefix(line, "/*") // a comment of a page's styles or scripts: no rule, as a regex cannot open with '*'
		return out
	}

	if p.cfg.Custom && !p.cfg.ABPFeed {
		if domain, ok := subtreeLine(line); ok {
			out.Rows = []DNSBLRow{{Text: rowText(domain)}}
			return out
		}
	}

	// An Adblock feed's other lines are dropped (path rules such as '.imgur.com/lumbar.gif'), except a hostname, a hosts
	// line or a hostname mask (issue #4272).
	if p.cfg.ABPFeed {
		row, ok := p.cfg.ICANN.abpFeedLine(line)
		if !ok {
			out.Unread = !isSkippableControlLine(line)
			return out
		}
		if row.ABP {
			out.Rows = []DNSBLRow{{ABP: true, Text: rowText(row.Text)}}
			return out
		}
		line = row.Text
	}

	line = strings.ReplaceAll(strings.ReplaceAll(line, "\t", " "), "%20", "")

	if strings.HasPrefix(line, "#") {
		if !p.cfg.Custom { // there a comment is only that
			out.Stop = strings.Contains(line, "Append critical updates below")
			p.revFormat = p.revFormat || strings.Contains(line, "The Spamhaus Project Ltd")
		}
		return out
	}

	if isSkippableControlLine(line) {
		out.Unread = strings.HasPrefix(line, `["`) || strings.HasPrefix(line, "[{") // JSON on one line, not a section's header
		return out
	}
	row := line
	line = strBefore(line, " #")

	if phpEmpty(line) {
		out.Unread = true
		return out
	}
	// Which column of an unknown table holds the domain is not to be guessed: read as a hosts line, a row gives any name in it (issue #5652).
	if isColumns(row) {
		p.fail(&out, line)
		return out
	}
	line = phpTrim(line)

	// Hosts format: the sink address before the first space goes; whatever follows the next space goes too.
	if !p.revFormat && strings.Contains(line, " ") {
		line = phpTrim(line[strings.Index(line, " "):])
	}
	line = strBefore(line, " ")

	lite := strings.Contains(line, ".") && ctypeAlnum(strings.ReplaceAll(line, ".", ""))
	if !lite {
		host, ok := p.extractHost(line, p.cfg.ParseMode != ParseLenient, p.cfg.ParseMode == ParsePorts, &out)
		if !ok {
			return out
		}
		line = host
	}
	line = phpTrim(line)

	// Padded decimal octets are decimal; a non-canonical IPv4 spelling is the address a client dials.
	if u, ok := ipv4Unpad(line); ok {
		line = u
	}
	decoded := false // a year, an HTTP status or a version decodes as an address, and is none to go by
	if ip, numeric, valid := ipv4NumericHost(line); numeric && (!valid || ip != line) {
		if !valid {
			p.fail(&out, line)
			return out
		}
		out.Messages = append(out.Messages, "\n  IP literal decoded: [ "+line+" ] -> [ "+ip+" ]")
		line, decoded = ip, true
	}

	host := strBefore(line, "/")
	if isIPAddrV4(host) || isIPAddrV6(host) {
		if p.cfg.DNSBLIP {
			p.collectFeedIP(host, line, &out)
		}
		out.Address, out.Unread = !decoded, decoded
		return out
	}

	// Unicode domains become punycode. Feeds are UTF-8: a name that is not valid UTF-8 does not convert and fails (issue #5053).
	if !phpEmpty(line) && !ctypePrint(line) {
		before := line
		line = idnToASCIIWildcard(before)
		if phpEmpty(line) {
			p.fail(&out, "")
			return out
		}
		out.Messages = append(out.Messages, "\n  IDN converted: [ "+before+" ]\t [ "+line+" ]")
	}

	line = strings.Trim(line, ".")

	if !domainOK(line) {
		if strings.HasPrefix(line, "@") { // yHosts '@' lines are skipped silently
			return out
		}
		if hosts, skip := dnsblSkipNames[line]; skip {
			out.Unread = !hosts
		} else {
			p.fail(&out, line)
		}
		return out
	}
	out.Rows = []DNSBLRow{{Text: rowText(strings.ToLower(line))}}
	return out
}

// subtreeLine is the domain of a typed line that begins with a dot, which stands for all its subdomains too, with that dot (issue #6119): a
// top-level domain may stand there alone. A comment may follow. ok is false for any other line.
func subtreeLine(line string) (domain string, ok bool) {
	domain, rest, _ := strings.Cut(strings.ReplaceAll(pfbStrip(line), "\t", " "), " ")
	if rest = strings.TrimLeft(rest, " "); !strings.HasPrefix(domain, ".") || rest != "" && rest[0] != '#' {
		return "", false
	}
	if domain = strings.TrimSuffix(domain, "."); !ctypePrint(domain) {
		domain = idnToASCIIWildcard(domain)
	}
	domain = strings.ToLower(domain)
	last := domain[strings.LastIndexByte(domain, '.')+1:]
	return domain, domainOK(domain) && strings.Trim(last, "0123456789") != ""
}

// pfb_dnsbl_is_skippable_control_line(): blank, '!', '//' and non-IPv6 '[...]' lines.
func isSkippableControlLine(line string) bool {
	line = pfbStrip(line)
	if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "//") {
		return true
	}
	if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
		return unbracketIP6(line) == line
	}
	return false
}
