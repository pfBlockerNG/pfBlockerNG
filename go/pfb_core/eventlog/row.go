package eventlog

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// What the rows say of a thing Core does not know, and of an AS it does not look up.
const (
	unknown        = "Unknown"
	unknownCountry = "Unk"
	asnOff         = "null"
)

// crowdSec is the feed the rows name for CrowdSec's rules.
const crowdSec = "CrowdSec"

// words is each action's word in a row, its type in the unified log, and its own log.
var words = map[firewall.Action]struct{ row, unified, log string }{
	firewall.Block:  {"block", "Block", "ip_block.log"},
	firewall.Permit: {"pass", "Permit", "ip_permit.log"},
	firewall.Match:  {"match", "Match", "ip_match.log"},
}

// row is what Core writes of one firewall event: its fields, and its line but for the duplicate mark. The format is the one the
// Alerts and Reports pages read (docs/misc/alerts-reports-pipeline.md).
type row struct {
	key                                         string // two events in a row with one key are duplicates
	dir, iface, proto, country, feed, name, asn string
	line                                        string
}

// listed is the packet's address that the rule's list holds, and the other one: the row's host and its client.
func listed(e *firewall.Event) (host, client netip.Addr) {
	if e.Rule.Side == firewall.Source {
		return e.Source, e.Destination
	}
	return e.Destination, e.Source
}

// ports are the row's two port columns: an event without ports has the firewall's words on the packet there.
func ports(e *firewall.Event) (source, destination string) {
	if e.Ports != nil {
		return fmt.Sprint(e.Ports.Source), fmt.Sprint(e.Ports.Destination)
	}
	detail := append(slices.Clone(e.Detail), "", "")
	return detail[0], detail[1]
}

func duplicateKey(e *firewall.Event) string {
	_, dport := ports(e)
	return strings.Join([]string{e.Rule.ID, string(e.Action), e.Source.String(), e.Destination.String(), dport}, " ")
}

// protocol is the row's protocol: TCP with its flags, which the rows of IPv6 packets have always left out.
func protocol(e *firewall.Event) string {
	name := strings.ToUpper(e.Protocol.Name)
	if name != "TCP" {
		return name
	}
	if e.Source.Is4() {
		return name + "-" + e.TCPFlags
	}
	return name + "-"
}

// client is the name the platform has for the event's other address: the one of a forwarded port goes first.
func client(e *firewall.Event, addr netip.Addr, names map[string]string) string {
	if e.Ports != nil {
		port := e.Ports.Destination
		if e.Rule.Side == firewall.Destination {
			port = e.Ports.Source
		}
		if name := names[fmt.Sprintf("%s:%d", addr, port)]; name != "" {
			return name
		}
	}
	if name := names[addr.String()]; name != "" {
		return name
	}
	return unknown
}

// render completes r with its line.
func (r *row) render(e *firewall.Event, zone *time.Location, entry, client string) {
	family := "6"
	if e.Source.Is4() {
		family = "4"
	}
	sport, dport := ports(e)
	as, domain, org := asColumns(r.asn)
	r.line = strings.Join([]string{e.Time.In(zone).Format(time.DateTime), e.Rule.ID, e.Interface, csvField(r.iface), words[e.Action].row, family,
		fmt.Sprint(e.Protocol.Number), r.proto, e.Source.String(), e.Destination.String(), sport, dport,
		r.dir, r.country, e.Rule.List, entry, csvField(r.feed), csvField(r.name), csvField(client), as, domain, org}, ",")
}

// fields are the event's fields for the security events' log, each that Core does not know left out. A duplicate names its
// protocol as the firewall does.
func (r *row) fields(e *firewall.Event, duplicate bool) []slog.Attr {
	proto, family := r.proto, 6
	if duplicate {
		proto = e.Protocol.Name
	}
	if e.Source.Is4() {
		family = 4
	}
	sport, dport := ports(e)
	attrs := []slog.Attr{slog.String("act", words[e.Action].row), slog.String("dir", r.dir), slog.String("if", r.iface), slog.String("proto", proto),
		slog.Any("src", e.Source), slog.Any("dst", e.Destination)}
	known := func(key, value string, not ...string) {
		if value != "" && !slices.Contains(not, value) {
			attrs = append(attrs, slog.String(key, value))
		}
	}
	known("sport", sport)
	known("dport", dport)
	attrs = append(attrs, slog.Int("ipver", family))
	known("geoip", r.country, unknownCountry)
	known("alias", e.Rule.List, unknown)
	known("feed", r.feed, unknown)
	known("host", r.name, unknown)
	known("asn", r.asn, unknown, asnOff)
	return attrs
}

// asText is an AS record (geoip.ASN) as the rows and the security events carry it: "|ASN:  AS64500 | domain:  example.com | name:
// Example Inc. |", its text safe in HTML.
func asText(blob string) string {
	blob = strings.TrimSpace(blob)
	if !strings.Contains(blob, "ASN:") {
		return unknown
	}
	return "|" + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;").Replace(blob)
}

// asColumns are the three columns of an AS: its number, its domain and its name; or what asn says instead of a record.
func asColumns(asn string) (number, domain, name string) {
	if !strings.HasPrefix(asn, "|") {
		return asn, "", ""
	}
	column := map[string]string{"asn": unknown}
	for part := range strings.SplitSeq(asn, "|") {
		if key, value, ok := strings.Cut(part, ":"); ok {
			if value = strings.TrimSpace(value); value != "" {
				column[strings.ToLower(strings.TrimSpace(key))] = spaceField(value)
			}
		}
	}
	return column["asn"], column["domain"], column["name"]
}

var newlines = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ")

// csvField is one CSV column on one line, quoted when it has to be.
func csvField(v string) string {
	v = newlines.Replace(v)
	if !strings.ContainsAny(v, `,"`) {
		return v
	}
	return quoted(v)
}

func csvRow(columns []string) string {
	fields := make([]string, len(columns))
	for i, c := range columns {
		fields[i] = csvField(c)
	}
	return strings.Join(fields, ",")
}

// spaceField is csvField for an AS's columns, where white space is quoted too.
func spaceField(v string) string {
	v = newlines.Replace(v)
	if !strings.ContainsAny(v, ",\" \t") {
		return v
	}
	return quoted(v)
}

func quoted(v string) string { return `"` + strings.ReplaceAll(v, `"`, `""`) + `"` }

// dnsblRow is the first column of the rows of pfB-DNS's DNSBL log.
const dnsblRow = "DNSBL-python"

// dnsblFields are the fields of a row of pfB-DNS's DNSBL log for the security events' log.
func dnsblFields(r []string) []slog.Attr {
	attrs := []slog.Attr{slog.String("act", "dnsbl"), slog.String("qname", r[2]), slog.String("qip", r[3]), slog.String("qtype", r[10])}
	if r[6] != "" {
		attrs = append(attrs, slog.String("group", r[6]))
	}
	if r[8] != "" {
		attrs = append(attrs, slog.String("feed", r[8]))
	}
	transport := r[11]
	if !slices.Contains([]string{"TCP", "UDP", "DoT", "DoH", "DoQ"}, transport) {
		transport = unknown
	}
	attrs = append(attrs, slog.String("btype", r[5]), slog.String("eval", r[7]), slog.String("transport", transport))
	if listener, err := netip.ParseAddr(r[12]); err == nil && listener.Zone() == "" && !listener.Unmap().IsUnspecified() {
		attrs = append(attrs, slog.Any("listener_ip", listener))
		if label := r[13]; label != "" && utf8.ValidString(label) &&
			!strings.ContainsFunc(label, func(c rune) bool { return unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) {
			attrs = append(attrs, slog.String("listener_interface", label))
		}
	}
	return attrs
}
