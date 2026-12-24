package eventlog

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// What the rows say of a thing Core does not know, and of an AS it does not look up.
const (
	unknown        = "Unknown"
	unknownCountry = "Unk"
	asnOff         = "null"
)

// crowdSec is the feed the rows name for CrowdSec's rules.
const crowdSec = "CrowdSec"

// feedless are the rules that go by no list of a feed, and the feed that their rows name.
var feedless = map[string]string{"crowdsec_v4": crowdSec, "crowdsec_v6": crowdSec, link.ZTAList: "pfB-ZTA"}

// words is each action's word in a row, its type in the unified log, and its own log.
var words = map[firewall.Action]struct{ row, unified, log string }{
	firewall.Block:  {"block", "Block", "ip_block.log"},
	firewall.Permit: {"pass", "Permit", "ip_permit.log"},
	firewall.Match:  {"match", "Match", "ip_match.log"},
}

// row is what Core writes of one firewall event: its fields, and its line but for the duplicate mark. The format is the one the
// Alerts and Reports pages read (docs/misc/alerts-reports-pipeline.md).
type row struct {
	of                                          *firewall.Event
	dir, iface, proto, country, feed, name, asn string
	entry, client                               string
	reputation                                  string // the /24 that Reputation blocked, "" for none
	as                                          string // the AS's record as the database has it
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
		return strconv.Itoa(int(e.Ports.Source)), strconv.Itoa(int(e.Ports.Destination))
	}
	detail := append(slices.Clone(e.Detail), "", "")
	return detail[0], detail[1]
}

// repeats is whether e repeats the event before it.
func repeats(e, before *firewall.Event) bool {
	if e.Rule.ID != before.Rule.ID || e.Action != before.Action || e.Source != before.Source || e.Destination != before.Destination {
		return false
	}
	_, dport := ports(e)
	_, earlier := ports(before)
	return dport == earlier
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
func (r *row) render(e *firewall.Event, zone *time.Location) {
	family := "6"
	if e.Source.Is4() {
		family = "4"
	}
	sport, dport := ports(e)
	as, domain, org := asColumns(r.asn)
	r.line = strings.Join([]string{e.Time.In(zone).Format(time.DateTime), e.Rule.ID, e.Interface, csvField(r.iface), words[e.Action].row, family,
		fmt.Sprint(e.Protocol.Number), r.proto, e.Source.String(), e.Destination.String(), sport, dport,
		r.dir, r.country, e.Rule.List, r.entry, csvField(r.feed), csvField(r.name), csvField(r.client), as, domain, org}, ",")
	if r.reputation != "" { // no column else: the row stays as it always was
		r.line += "," + r.reputation
	}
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
	known("reputation", r.reputation)
	return attrs
}

// htmlText is built at its first use, so it is one for all.
var htmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;")

// asText is an AS record (geoip.ASN) as the rows and the security events carry it: "|ASN:  AS64500 | domain:  example.com | name:
// Example Inc. |", its text safe in HTML.
func asText(blob string) string {
	blob = strings.TrimSpace(blob)
	if !strings.Contains(blob, "ASN:") {
		return unknown
	}
	return "|" + htmlText.Replace(blob)
}

// asColumns are the three columns of an AS: its number, its domain and its name; or what asn says instead of a record.
func asColumns(asn string) (number, domain, name string) {
	if !strings.HasPrefix(asn, "|") {
		return asn, "", ""
	}
	as := asValues(asn)
	return cmp.Or(spaceField(as["asn"]), unknown), spaceField(as["domain"]), spaceField(as["name"])
}

// asValues are the values of an AS's record: asn, domain and name.
func asValues(record string) map[string]string {
	values := map[string]string{}
	for part := range strings.SplitSeq(record, "|") {
		if key, value, ok := strings.Cut(part, ":"); ok {
			if value = strings.TrimSpace(value); value != "" {
				values[strings.ToLower(strings.TrimSpace(key))] = value
			}
		}
	}
	return values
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
	attrs = append(attrs, slog.String("btype", r[5]), slog.String("eval", r[7]), slog.String("transport", r[11]))
	if r[12] != "" {
		attrs = append(attrs, slog.String("listener_ip", r[12]))
	}
	if r[13] != "" {
		attrs = append(attrs, slog.String("listener_interface", r[13]))
	}
	if len(r) > 14 {
		attrs = append(attrs, slog.String("policy", r[14]))
	}
	return attrs
}
