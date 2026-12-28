package feedparse

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// FailRecord is one parse-error record of a feed (pfb_parse_fail_log()): the line number, the line as the parser shows it
// ("null" when it has none) and the raw line without its trailing CR and LF.
type FailRecord struct {
	LineNo    int
	Line, Raw string
}

// Sink receives what the feed loops log, as the feed is read: the parser's notices (pfb_logger()) in order, and each parse-error
// record (pfb_parse_fail_log()). The PHP loops write both to log files as they go, and so nothing is kept for the result to
// carry: a hostile feed of failing lines costs the callbacks, not memory. Either callback may be nil.
type Sink struct {
	Message func(msg string)
	Fail    func(rec FailRecord)
}

func (s Sink) message(msg string) {
	if s.Message != nil {
		s.Message(msg)
	}
}

func (s Sink) fail(rec FailRecord) {
	if s.Fail != nil {
		s.Fail(rec)
	}
}

// Placeholder outcomes of ParseIPFeed.
const (
	PlaceholderEmpty      = "empty"      // the feed had no content line and yielded no entry
	PlaceholderSuppressed = "suppressed" // the filter for reserved addresses dropped every IPv6 entry
)

// NoProbe is the content argument of ParseIPFeed when there was nothing to count: no file to probe, or one of zero bytes.
const NoProbe = -1

// Reading is what a feed's lines with content gave the parser, before any rule takes an entry away (issue #5126).
type Reading struct {
	Unread int  // lines that gave no entry and are neither a comment nor a header; whole only while Valid is false
	Valid  bool // an entry was read, kept or left out by a setting
	begun  bool // a line with content was read
	array  bool // the last line was counted, and is the name above a printed array
}

// NoUsableEntry reports a feed that has content, of which the parser could read none.
func (r Reading) NoUsableEntry() bool { return r.Unread > 0 && !r.Valid }

// noEntry counts line, which gave no entry, as unread unless the parser knows what it is. A comment, a line without a letter or
// digit, a lone XML tag and a header that opens the feed are no unread content; domains is whether a domain is an entry, and so no header's field.
func (r *Reading) noEntry(line string, known, domains bool) {
	line = pfbStrip(line)
	// "Array" above "(" is the frame of a list too, the ISC threat lists' text form (issue #5136); alone it is a failed script's word.
	if line == "(" && r.array {
		r.Unread--
	}
	r.array = false
	if !isContentLine(line) || loneTagRE.MatchString(line) || !strings.ContainsFunc(line, func(c rune) bool {
		return unicode.IsLetter(c) || unicode.IsDigit(c) || c == utf8.RuneError // a byte of an unknown encoding
	}) {
		return
	}
	if !known && (r.begun || !isHeader(line, domains)) {
		r.Unread++
		r.array = line == "Array"
	}
	r.begun = true
}

// loneTagRE is a line of an XML list that has nothing in it: its declaration, or one tag without attributes.
var loneTagRE = regexp.MustCompile(`^<(\?xml .*\?|/?\w+/?)>$`)

var headerFieldRE = regexp.MustCompile(`^[A-Za-z0-9_.-]*[A-Za-z][A-Za-z0-9_.-]*$`)

// isHeader reports a line of two or more names between tabs or commas, each with quotes and blanks around it or without.
func isHeader(line string, domains bool) bool {
	sep := ","
	if strings.Contains(line, "\t") {
		sep = "\t"
	}
	fields := strings.Split(line, sep)
	return len(fields) > 1 && !slices.ContainsFunc(fields, func(f string) bool {
		f = strings.Trim(f, ` "'`)
		return !headerFieldRE.MatchString(f) || domains && domainOK(f)
	})
}

// IPFeed is what the IP loop keeps of one feed: the entry count, the failed lines, whether the filter for reserved addresses dropped valid IPv6
// entries, or any of a Resolved list, and the placeholder written instead of an empty result ("" for none).
type IPFeed struct {
	Entries, ParseFail int
	Suppressed         bool
	Placeholder        string
	Reading
}

// ParseIPFeed is pfb_ip_parse_feed() and the empty-feed block after it, over the whole feed r: every entry goes to out, one
// per line, and so does the placeholder when there is no entry (ph is the Placeholder IP Address setting). Lines up to 1 MiB follow
// fgets(); a longer one is skipped to its newline and recorded as a parse failure. Notices and parse-error records go to the sink as read.
// A feed that cannot be read to its end or written whole is an error and no placeholder: the caller keeps its last known-good list, and what out received
// until then is partial, so the caller writes to a temporary file and renames it once there is no error.
//
// content is the empty-feed probe, the caller's: CountContent of the file the old path probes, the raw .orig, or the staged
// copy after a pre-script. What r holds says nothing about it (a .norm has lost its BOM and control characters, which are
// content to the probe). The placeholder is written when content is 0 and there is no entry, unless the list is custom, or, for
// an IPv6 list and a Resolved one, when the filter for reserved addresses dropped every entry.
func ParseIPFeed(r io.Reader, cfg IPConfig, ph string, content int, out io.Writer, sink Sink) (IPFeed, error) {
	var feed IPFeed
	lineNo := 0
	w := bufio.NewWriter(out)
	err := eachLine(r, func(line string, overlong, content bool) error {
		lineNo++
		if overlong {
			if content {
				feed.Unread++
			}
			feed.ParseFail++
			sink.fail(FailRecord{LineNo: lineNo, Line: "line over 1 MiB", Raw: "line over 1 MiB"})
			return nil
		}
		l := ParseIPLine(line, cfg)
		for _, entry := range l.Entries {
			w.WriteString(entry)
			if err := w.WriteByte('\n'); err != nil {
				return err
			}
			feed.Entries++
		}
		switch {
		case feed.Valid:
		case len(l.Entries) > 0 || leftOutIP(line, cfg):
			feed.Valid = true
		default:
			feed.noEntry(line, false, false)
		}
		feed.Suppressed = feed.Suppressed || l.Suppressed
		feed.ParseFail += l.ParseFail
		for _, msg := range l.Messages {
			sink.message(msg)
		}
		if l.DetailedParseFail {
			sink.fail(FailRecord{LineNo: lineNo, Line: nullIfEmpty(l.Line), Raw: rawLine(line)})
		}
		return nil
	})
	if err != nil {
		return feed, err
	}
	switch {
	case feed.Entries > 0:
	case !cfg.Custom && content == 0:
		feed.Placeholder = PlaceholderEmpty
	case feed.Suppressed && (cfg.VType == "_v6" || cfg.Resolved):
		feed.Placeholder = PlaceholderSuppressed
	}
	if feed.Placeholder != "" {
		if cfg.VType == "_v6" {
			w.WriteString("::")
		}
		w.WriteString(ph)
		w.WriteByte('\n')
	}
	return feed, w.Flush()
}

// leftOutIP reports whether line, which gave no entry, holds one that the filter for reserved addresses leaves out, opens with an address, such as one of
// the other family, or names 0.0.0.0, as a feed does that has nothing today. A comment holds none, and an address of the other
// family inside a line is none: a page may name its visitor's.
func leftOutIP(line string, cfg IPConfig) bool {
	stripped := pfbStrip(line)
	if !isContentLine(stripped) {
		return false
	}
	for i, field := range strings.FieldsFunc(stripped, func(c rune) bool { return unicode.IsSpace(c) || strings.ContainsRune(`,;"`, c) }) {
		if (i == 0 || strings.HasPrefix(field, "0.0.0.0")) && (validateIPv4(field) || validateIPv6(field)) {
			return true
		}
	}
	cfg.ReservedFilter = false
	return len(ParseIPLine(line, cfg).Entries) > 0
}

// CountContent is the empty-feed probe, pfb_ip_feed_content_count() behind the old path's file_exists() and filesize() > 0 gate:
// the number of content lines (see isContentLine) of the file at path, or NoProbe when it is missing, empty or cannot be read to
// its end, which is no placeholder. A path that is no regular file is no content either: it is not opened, so that a FIFO
// there cannot block the open.
func CountContent(path string) int {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return NoProbe
	}
	f, err := os.Open(path)
	if err != nil {
		return NoProbe
	}
	defer f.Close()
	n, hasBytes := 0, false
	err = eachLine(f, func(line string, overlong, content bool) error {
		if overlong {
			hasBytes = true
			if content {
				n++
			}
			return nil
		}
		hasBytes = hasBytes || len(line) > 0
		if isContentLine(line) {
			n++
		}
		return nil
	})
	if err != nil || !hasBytes {
		return NoProbe
	}
	return n
}

// isContentLine is the empty-feed probe's line test (pfb_ip_feed_content_count()): a line that is not blank and does not start,
// after any whitespace, with '#', ';', '!' or '//'. Whitespace is ASCII, as in grep's C locale.
func isContentLine(line string) bool {
	line = strings.TrimLeft(line, " \t\n\v\f\r")
	return line != "" && !strings.ContainsRune("#;!", rune(line[0])) && !strings.HasPrefix(line, "//")
}

// DNSBLFeed is what the DNSBL loop keeps of one feed: the rows written, the IPs found per family (de-duplicated, in the order
// first seen), whether any was found, the strict-scheme skips and whether the feed ended at the hpHosts marker.
type DNSBLFeed struct {
	Rows          int
	IP4, IP6      []string
	UpdateIP      bool
	SchemeSkipped int
	Stopped       bool
	Reading
}

var errFeedEnd = errors.New("end of feed")

func canonicalDNSBLPrefix(ip string) (netip.Prefix, bool) {
	if strings.IndexByte(ip, '/') >= 0 {
		prefix, err := netip.ParsePrefix(ip)
		if err != nil || prefix.Addr().Zone() != "" {
			return netip.Prefix{}, false
		}
		var buf [64]byte
		if !sameBytesString(prefix.AppendTo(buf[:0]), ip) {
			return netip.Prefix{}, false
		}
		return prefix, true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	var buf [64]byte
	if !sameBytesString(addr.AppendTo(buf[:0]), ip) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func sameBytesString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		if s[i] != b[i] {
			return false
		}
	}
	return true
}

// ParseDNSBLFeed is pfb_dnsbl_parse_feed() and the IP de-duplication after it, over the whole feed r: every row goes to out as
// an NDJSON line (pfb_dnsbl_ndjson_emit_row()), the hpHosts end marker ends the feed, and the parser's notices and the
// parse-error records go to the sink as they come. A line over 1 MiB is skipped and recorded as a parse failure. A feed that cannot
// be read to its end or written whole is an error, and what out received until then is partial.
//
// The notices are those the old path logs from its line parser: an IP literal decoded, an IDN converted and a /0 CIDR clamped to
// its single host. Its ABP IPv4 regex expansion has a fourth, for a thrown Throwable that only its test seam can raise; Core's
// expansion cannot throw, so has none.
func ParseDNSBLFeed(r io.Reader, cfg DNSBLConfig, out io.Writer, sink Sink) (DNSBLFeed, error) {
	var feed DNSBLFeed
	p := NewDNSBLParser(cfg)
	seen4 := make(map[[5]byte]struct{})
	seen6 := make(map[[17]byte]struct{})
	seenStr := make(map[string]struct{})
	w := bufio.NewWriter(out)
	emit := newRowEncoder(w)
	lineNo := 0
	// Compact keys keep canonical addresses small; non-canonical forms retain PHP's exact-string identity.
	collect := func(dst *[]string, ips []string) {
		for _, ip := range ips {
			prefix, canonical := canonicalDNSBLPrefix(ip)
			if !canonical {
				if _, exists := seenStr[ip]; exists {
					continue
				}
				seenStr[ip] = struct{}{}
				*dst = append(*dst, ip)
				continue
			}
			addr := prefix.Addr()
			if addr.Is4() {
				bytes := addr.As4()
				key := [5]byte{byte(prefix.Bits()), bytes[0], bytes[1], bytes[2], bytes[3]}
				if _, exists := seen4[key]; exists {
					continue
				}
				seen4[key] = struct{}{}
			} else {
				bytes := addr.As16()
				key := [17]byte{byte(prefix.Bits())}
				copy(key[1:], bytes[:])
				if _, exists := seen6[key]; exists {
					continue
				}
				seen6[key] = struct{}{}
			}
			*dst = append(*dst, ip)
		}
	}
	err := eachLine(r, func(line string, overlong, content bool) error {
		lineNo++
		if overlong {
			if content {
				feed.Unread++
			}
			sink.fail(FailRecord{LineNo: lineNo, Line: "line over 1 MiB", Raw: "line over 1 MiB"})
			return nil
		}
		l := p.Line(line)
		for _, msg := range l.Messages {
			sink.message(msg)
		}
		if l.Stop {
			feed.Stopped = true
			return errFeedEnd
		}
		if l.Address || len(l.Rows) > 0 && !l.Unread {
			feed.Valid = true
		} else {
			feed.noEntry(line, !l.Unread, true)
		}
		for _, f := range l.Fail {
			sink.fail(FailRecord{LineNo: lineNo, Line: f, Raw: rawLine(line)})
		}
		collect(&feed.IP4, l.IP4)
		collect(&feed.IP6, l.IP6)
		feed.UpdateIP = feed.UpdateIP || len(l.IP4) > 0 || len(l.IP6) > 0
		feed.SchemeSkipped += l.SchemeSkipped
		for _, row := range l.Rows {
			if err := emit(row); err != nil {
				return err
			}
			feed.Rows++
		}
		return nil
	})
	if err != nil && !errors.Is(err, errFeedEnd) {
		return feed, err
	}
	return feed, w.Flush()
}

// newRowEncoder returns the writer of a row as pfb_dnsbl_ndjson_emit_row() writes it, json_encode() with JSON_UNESCAPED_SLASHES
// and JSON_UNESCAPED_UNICODE: an NDJSON line ["d","text"] or ["a","text"]. The text is valid UTF-8 (see rowText). Like PHP under
// JSON_UNESCAPED_UNICODE, encoding/json still escapes U+2028 and U+2029; only its HTML escaping has to go.
func newRowEncoder(w io.Writer) func(DNSBLRow) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return func(r DNSBLRow) error {
		kind := "d"
		if r.ABP {
			kind = "a"
		}
		return enc.Encode([2]string{kind, r.Text})
	}
}

const maxFeedLineBytes = 1 << 20

// eachLine bounds stored lines at 1 MiB including LF, drains longer lines, and calls f once per line. A read error discards the
// unfinished line, as fgets()'s caller does.
func eachLine(r io.Reader, f func(line string, overlong, content bool) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	line := make([]byte, 0, 64<<10)
	var first, second byte
	haveFirst, haveSecond, overlong := false, false, false
	for {
		part, err := br.ReadSlice('\n')
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return err
		}
		for _, c := range part {
			if c == '\n' {
				break
			}
			if !haveFirst {
				if c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r' {
					continue
				}
				first, haveFirst = c, true
				if c != '/' {
					break
				}
			} else if first == '/' && !haveSecond {
				second, haveSecond = c, true
				break
			}
		}
		if !overlong {
			if len(part) > maxFeedLineBytes-len(line) {
				overlong, line = true, nil
			} else {
				line = append(line, part...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if len(line) > 0 || overlong {
			content := haveFirst && first != '#' && first != ';' && first != '!' && !(first == '/' && haveSecond && second == '/')
			if ferr := f(string(line), overlong, content); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		line = line[:0]
		first, second = 0, 0
		haveFirst, haveSecond, overlong = false, false, false
	}
}

// rawLine is a line as pfb_parse_fail_log() shows it: without its trailing CR and LF characters.
func rawLine(line string) string { return strings.TrimRight(line, "\r\n") }

// nullIfEmpty is pfb_parse_fail_log()'s line field for the IP loop: only the empty string becomes "null" ("0" stays).
func nullIfEmpty(line string) string {
	if line == "" {
		return "null"
	}
	return line
}
