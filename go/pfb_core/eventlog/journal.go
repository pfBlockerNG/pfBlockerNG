package eventlog

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// What goes to a platform's journal (#4980), as internal/journalport writes it. The names of the fields are a contract:
// docs/misc/core-api-protocol.md, "The journal".

// entryFields are an entry's values by name. One that is not known has no field.
type entryFields []slog.Attr

func (f *entryFields) add(name, value string, unknowns ...string) {
	if value != "" && !slices.Contains(unknowns, value) {
		*f = append(*f, slog.String(name, value))
	}
}

// get is a field's value, "" without one.
func (f entryFields) get(name string) string {
	for _, a := range f {
		if a.Key == name {
			return a.Value.String()
		}
	}
	return ""
}

// about says the named fields that are there, as `: list pfB_Top_v4, feed Abuse`.
func (f entryFields) about(names ...string) string {
	var known []string
	for _, name := range names {
		if v := f.get(name); v != "" {
			known = append(known, strings.ToLower(name)+" "+v)
		}
	}
	if known == nil {
		return ""
	}
	return ": " + strings.Join(known, ", ")
}

// entry writes f to the journal h.
func (f entryFields) entry(h slog.Handler, at time.Time, message string) {
	r := slog.NewRecord(at, slog.LevelInfo, message, 0)
	r.AddAttrs(f...)
	_ = h.Handle(context.Background(), r) // the journal's port counts what it loses
}

func repeated(repeat bool) string {
	if repeat {
		return "1"
	}
	return "0"
}

var verbs = map[firewall.Action]string{firewall.Block: "Blocked", firewall.Permit: "Permitted", firewall.Match: "Matched"}

// toJournal writes e, which l.last is of.
func (l *Log) toJournal(e *firewall.Event, repeat bool) {
	f := l.last.entryFields(e, repeat)
	source, destination := e.Source.String(), e.Destination.String()
	if e.Ports != nil {
		source, destination = netip.AddrPortFrom(e.Source, e.Ports.Source).String(), netip.AddrPortFrom(e.Destination, e.Ports.Destination).String()
	}
	f.entry(l.Journal, e.Time, fmt.Sprintf("%s %s %s to %s on %s%s", verbs[e.Action], f.get("PROTOCOL"), source, destination, l.last.iface,
		f.about("LIST", "FEED", "REPUTATION", "COUNTRY", "HOST")))
}

// entryFields are the fields of e's entry.
func (r *row) entryFields(e *firewall.Event, repeat bool) entryFields {
	family := "6"
	if e.Source.Is4() {
		family = "4"
	}
	var f entryFields
	f.add("KIND", "firewall")
	f.add("ACTION", string(e.Action))
	f.add("REPEAT", repeated(repeat))
	f.add("RULE", e.Rule.ID)
	f.add("LIST", e.Rule.List)
	f.add("FEED", r.feed, unknown)
	f.add("ENTRY", r.entry, unknown)
	f.add("REPUTATION", r.reputation)
	f.add("DIRECTION", r.dir)
	f.add("INTERFACE", r.iface)
	f.add("DEVICE", e.Interface)
	f.add("IP_VERSION", family)
	f.add("PROTOCOL", strings.ToUpper(e.Protocol.Name))
	f.add("PROTOCOL_NUMBER", fmt.Sprint(e.Protocol.Number))
	f.add("TCP_FLAGS", e.TCPFlags)
	f.add("SOURCE", e.Source.String())
	f.add("DESTINATION", e.Destination.String())
	if e.Ports != nil {
		f.add("SOURCE_PORT", fmt.Sprint(e.Ports.Source))
		f.add("DESTINATION_PORT", fmt.Sprint(e.Ports.Destination))
	}
	for i, detail := range e.Detail {
		f.add(fmt.Sprintf("DETAIL_%d", i+1), detail)
	}
	f.add("COUNTRY", r.country, unknownCountry)
	f.add("HOST", r.name, unknown)
	f.add("CLIENT_NAME", r.client, unknown)
	as := asValues(r.as)
	f.add("ASN", as["asn"])
	f.add("ASN_DOMAIN", as["domain"])
	f.add("ASN_NAME", as["name"])
	return f
}

// homoglyphAlert is the block type of a name that looks like another one and is only reported: it still resolves.
const homoglyphAlert = "Homoglyph_Alert"

// DNSJournal takes the rows of pfB-DNS's logs (decider.Options.Rows) to the journal h, at the time they come. It does not wait, as
// little as h does.
func DNSJournal(h slog.Handler, now func() time.Time) func(line string, columns []string) {
	return func(_ string, c []string) {
		var f entryFields
		if c[0] == dnsblRow {
			action, verb := "block", "Blocked"
			if c[5] == homoglyphAlert {
				action, verb = "alert", "Allowed the lookalike name"
			}
			f.add("KIND", "dnsbl")
			f.add("ACTION", action)
			f.add("REPEAT", repeated(c[9] == "-"))
			f.add("QNAME", c[2], unknown)
			f.add("CLIENT", c[3])
			f.add("BLOCK_TYPE", c[5])
			f.add("GROUP", c[6])
			f.add("EVALUATED", c[7])
			f.add("FEED", c[8])
			f.add("QTYPE", c[10], unknown)
			f.listener(c[11:])
			f.entry(h, now(), fmt.Sprintf("%s %s for %s%s", verb, f.question(), c[3], f.about("GROUP", "FEED")))
			return
		}
		f.add("KIND", "dns_reply")
		f.add("REPLY_FROM", c[2])
		f.add("QTYPE", c[3], unknown)
		f.add("ANSWER_TYPE", c[4], unknown)
		f.add("TTL", c[5], unknownCountry)
		f.add("QNAME", c[6], unknown)
		f.add("CLIENT", c[7])
		f.add("ANSWER", c[8], unknown)
		f.add("COUNTRY", c[9], "unk")
		f.listener(c[10:])
		message := fmt.Sprintf("Answered %s for %s", f.question(), c[7])
		if answer := f.get("ANSWER"); answer != "" {
			message += ": " + answer
		}
		f.entry(h, now(), message)
	}
}

// question is the name asked for and its type; pfB-DNS has no name for a query for the root.
func (f entryFields) question() string {
	q := cmp.Or(f.get("QNAME"), "a query without a name")
	if t := f.get("QTYPE"); t != "" {
		q += " (" + t + ")"
	}
	return q
}

// listener adds a row's last columns: the transport, the listener's address and interface, and when a Group Policy decided, its ID and, of a
// reply, what it did and the rule. A reply that
// an allow let through although a list or a setting blocks the name has these columns too, with an empty ID where Baseline decided, and
// then the feed, the group and the entry of that block.
func (f *entryFields) listener(c []string) {
	f.add("TRANSPORT", c[0], unknown)
	f.add("LISTENER", c[1])
	f.add("LISTENER_INTERFACE", c[2])
	for i, v := range c[3:] {
		f.add([]string{"POLICY", "POLICY_ACTION", "POLICY_RULE", "FEED", "GROUP", "EVALUATED"}[i], v)
	}
}
