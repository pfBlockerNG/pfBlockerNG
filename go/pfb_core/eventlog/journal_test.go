package eventlog

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/journalport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/journalport/journaltest"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// journaled is a Log that writes its events to a journal.
func journaled(t *testing.T, set func(*rig, *Config)) (*rig, *journaltest.Journal) {
	t.Helper()
	var journal *journaltest.Journal
	r := start(t, func(r *rig, c *Config) {
		path := filepath.Join(r.dir, "journal")
		journal = journaltest.Listen(t, path)
		port := journalport.Open(path, t.Logf)
		t.Cleanup(port.Stop)
		c.Journal = port
		if set != nil {
			set(r, c)
		}
	})
	return r, journal
}

// wantEntry compares an entry with want and the fields every entry has.
func wantEntry(t *testing.T, got, want journaltest.Entry) {
	t.Helper()
	want = maps.Clone(want)
	want["PRIORITY"], want["SYSLOG_IDENTIFIER"] = "6", "pfblockerng"
	if !maps.Equal(got, want) {
		for _, name := range slices.Sorted(maps.Keys(want)) {
			if got[name] != want[name] {
				t.Errorf("%s = %q, want %q", name, got[name], want[name])
			}
		}
		for _, name := range slices.Sorted(maps.Keys(got)) {
			if _, ok := want[name]; !ok {
				t.Errorf("%s = %q, want no such field", name, got[name])
			}
		}
	}
}

// Each firewall entry has every value of its row in a field of its own, as it is, without the row's quotes and HTML; the event's
// own time in full; and no field for what Core does not know. No row is written, and syslog gets nothing whatever its setting.
func TestAFirewallEventIsAnEntryOfTheJournal(t *testing.T) {
	r, journal := journaled(t, func(r *rig, c *Config) {
		r.on.Store(true)
		r.unnamed = true
		r.settings.Store(&Settings{RDNS: true, ASN: true})
		writeLists(t, r.dir, map[string][]string{"deny/Abuse_v4.txt": {"192.0.2.0/24"}, "permit/Allow_v6.txt": {"2001:db8::1"}})
		c.LookupAddr = func(_ context.Context, addr string) ([]string, error) {
			if addr == "192.0.2.1" {
				return []string{"host.example\nPFB_LIST=forged."}, nil
			}
			return nil, nil
		}
	})
	r.SetNames(platform.Firewall{Interfaces: map[string]string{"em0": `WAN, "out"`}, Clients: map[string]string{"192.168.89.2": "nas <1>"}})

	tcp := block("192.0.2.1", 443)
	tcp.Time = time.Date(2026, 7, 1, 14, 0, 0, 250000000, time.FixedZone("", 7200))
	tcp.Protocol, tcp.TCPFlags = firewall.Protocol{Number: 6, Name: "tcp"}, "SA"
	r.Events([]firewall.Event{tcp})
	first := journaltest.Entry{"PFB_KIND": "firewall", "PFB_ACTION": "block", "PFB_REPEAT": "0", "PFB_TIME": "2026-07-01T12:00:00.25Z",
		"PFB_RULE": "1770000001", "PFB_DEVICE": "em0", "PFB_INTERFACE": `WAN, "out"`, "PFB_DIRECTION": "in", "PFB_IP_VERSION": "4",
		"PFB_PROTOCOL": "TCP", "PFB_PROTOCOL_NUMBER": "6", "PFB_TCP_FLAGS": "SA", "PFB_SOURCE": "192.0.2.1", "PFB_DESTINATION": "192.168.89.2",
		"PFB_SOURCE_PORT": "1", "PFB_DESTINATION_PORT": "443", "PFB_LIST": "pfB_X_v4", "PFB_FEED": "Abuse_v4", "PFB_ENTRY": "192.0.2.0/24",
		"PFB_HOST": `host.example\x0aPFB_LIST=forged`, "PFB_CLIENT_NAME": "nas <1>",
		"PFB_ASN": "AS64500", "PFB_ASN_DOMAIN": "example.com", "PFB_ASN_NAME": "Example Inc.",
		"MESSAGE": `Blocked TCP 192.0.2.1:1 to 192.168.89.2:443 on WAN, "out": list pfB_X_v4, feed Abuse_v4, host host.example\x0aPFB_LIST=forged`}
	got := journal.Next()
	wantEntry(t, got, first)

	// a repeat is an entry of its own, with its own values
	again := tcp
	again.Time, again.Ports = tcp.Time.Add(time.Second), &firewall.Ports{Source: 2, Destination: 443}
	r.Events([]firewall.Event{again})
	repeat := maps.Clone(first)
	repeat["PFB_REPEAT"], repeat["PFB_TIME"], repeat["PFB_SOURCE_PORT"] = "1", "2026-07-01T12:00:01.25Z", "2"
	repeat["MESSAGE"] = `Blocked TCP 192.0.2.1:2 to 192.168.89.2:443 on WAN, "out": list pfB_X_v4, feed Abuse_v4, host host.example\x0aPFB_LIST=forged`
	wantEntry(t, journal.Next(), repeat)
	r.Events([]firewall.Event{again})
	wantEntry(t, journal.Next(), repeat) // of the first one too
	r.Cleared()                          // a log was emptied, which no entry is in
	r.Events([]firewall.Event{again})
	wantEntry(t, journal.Next(), repeat)
	elsewhere := again // the same packet on another interface
	elsewhere.Interface = "em7"
	r.Events([]firewall.Event{elsewhere})
	repeat["PFB_INTERFACE"], repeat["PFB_DEVICE"] = "em7", "em7"
	repeat["MESSAGE"] = `Blocked TCP 192.0.2.1:2 to 192.168.89.2:443 on em7: list pfB_X_v4, feed Abuse_v4, host host.example\x0aPFB_LIST=forged`
	wantEntry(t, journal.Next(), repeat)

	six := firewall.Event{Time: tcp.Time, Rule: firewall.Rule{ID: "allow", List: "pfB_Allow_v6", Side: firewall.Destination}, Action: firewall.Permit,
		Interface: "em1", Direction: firewall.In, Protocol: firewall.Protocol{Number: 6, Name: "TCP"}, TCPFlags: "S", Source: netip.MustParseAddr("2001:db8::2"),
		Destination: netip.MustParseAddr("2001:db8::1"), Ports: &firewall.Ports{Source: 3, Destination: 80}}
	r.Events([]firewall.Event{six})
	wantEntry(t, journal.Next(), journaltest.Entry{"PFB_KIND": "firewall", "PFB_ACTION": "permit", "PFB_REPEAT": "0", "PFB_TIME": "2026-07-01T12:00:00.25Z",
		"PFB_RULE": "allow", "PFB_DEVICE": "em1", "PFB_INTERFACE": "em1", "PFB_DIRECTION": "out", "PFB_IP_VERSION": "6", "PFB_PROTOCOL": "TCP",
		"PFB_PROTOCOL_NUMBER": "6", "PFB_TCP_FLAGS": "S", "PFB_SOURCE": "2001:db8::2", "PFB_DESTINATION": "2001:db8::1", "PFB_SOURCE_PORT": "3",
		"PFB_DESTINATION_PORT": "80", "PFB_LIST": "pfB_Allow_v6", "PFB_FEED": "Allow_v6", "PFB_ENTRY": "2001:db8::1",
		"PFB_ASN": "AS64501", "PFB_ASN_DOMAIN": "example.net", "PFB_ASN_NAME": "Ex\u00e4mple Net",
		"MESSAGE": "Permitted TCP [2001:db8::2]:3 to [2001:db8::1]:80 on em1: list pfB_Allow_v6, feed Allow_v6"})

	ping := block("2.125.160.216", 0)
	ping.Action, ping.Ports, ping.Detail, ping.Protocol = firewall.Match, nil, []string{"request", "77"}, firewall.Protocol{Number: 1, Name: "icmp"}
	r.Events([]firewall.Event{ping})
	got = journal.Next()
	for name, want := range map[string]string{"PFB_ACTION": "match", "PFB_PROTOCOL": "ICMP", "PFB_DETAIL_1": "request", "PFB_DETAIL_2": "77", "PFB_COUNTRY": "GB",
		"MESSAGE": `Matched ICMP 2.125.160.216 to 192.168.89.2 on WAN, "out": list pfB_X_v4, country GB`} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}
	for _, name := range []string{"PFB_SOURCE_PORT", "PFB_DESTINATION_PORT", "PFB_TCP_FLAGS", "PFB_FEED", "PFB_ENTRY", "PFB_HOST", "PFB_ASN"} {
		if v, ok := got[name]; ok {
			t.Errorf("%s = %q of what nobody knows, want no field", name, v)
		}
	}

	r.Stop()
	r.silent()
	if logs, _ := filepath.Glob(filepath.Join(r.dir, "*.log")); len(logs) > 0 || len(r.said()) > 0 {
		t.Errorf("the logs %q are written, and %q logged, with a journal", logs, r.said())
	}
}

// The AS is in its three fields as the database has it, not as HTML.
func TestTheASIsInItsFields(t *testing.T) {
	for blob, want := range map[string][3]string{
		" ASN:  AS1 | domain:  a.example | name:  <b>Smith, \"&\" Son's</b> |": {"AS1", "a.example", `<b>Smith, "&" Son's</b>`},
		"ASN:  AS2 | domain:   | name:  |":                                     {"AS2", "", ""},
		"":                                                                     {"", "", ""},
	} {
		r := row{of: &firewall.Event{}, as: blob}
		fields := map[string]string{}
		for _, f := range r.entryFields(&firewall.Event{}, false) {
			fields[f.Key] = f.Value.String()
		}
		if got := [3]string{fields["ASN"], fields["ASN_DOMAIN"], fields["ASN_NAME"]}; got != want {
			t.Errorf("%q gives %q, want %q", blob, got, want)
		}
	}
}

// pfB-DNS's rows keep going to the unified log, and its blocks to syslog, while only the firewall's events have a journal.
func TestTheRowsOfPfBDNSStayInTheUnifiedLogWithoutAJournalOfTheirOwn(t *testing.T) {
	r, journal := journaled(t, func(r *rig, _ *Config) { r.on.Store(true) })
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	if got := journal.Next()["PFB_SOURCE"]; got != "192.0.2.1" {
		t.Errorf("the entry is of %q", got)
	}
	r.DNSRow("the row", []string{dnsblRow, "2026-12-16 10:00:30", "a.example", "192.168.89.15", "Python", "DNSBL", "G", "a.example", "F", "+", "A", "UDP", "", ""})
	if rows := r.rows(unifiedLog, 1); !slices.Equal(rows, []string{"the row"}) {
		t.Errorf("unified.log = %q, want pfB-DNS's row alone", rows)
	}
	r.sent()
	if _, err := os.Stat(filepath.Join(r.dir, "ip_block.log")); err == nil {
		t.Error("ip_block.log is written with a journal")
	}
}

// Each of pfB-DNS's rows is an entry with every value of the row in a field of its own.
func TestARowOfPfBDNSIsAnEntryOfTheJournal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "j")
	journal := journaltest.Listen(t, path)
	port := journalport.Open(path, t.Logf)
	defer port.Stop()
	at := time.Date(2026, 7, 1, 14, 0, 0, 250000000, time.FixedZone("", 7200))
	write := DNSJournal(port, func() time.Time { return at })
	for what, c := range map[string]struct {
		columns []string
		want    journaltest.Entry
	}{
		"a block": {[]string{"DNSBL-python", "2026-07-01 14:00:00", "ads.example", "192.168.89.15", "Python", "DNSBL", "Ads, \"all\"", "example", "Easy", "+", "A", "DoT", "192.168.89.1", "B\u00fcro"},
			journaltest.Entry{"PFB_KIND": "dnsbl", "PFB_ACTION": "block", "PFB_REPEAT": "0", "PFB_QNAME": "ads.example", "PFB_CLIENT": "192.168.89.15", "PFB_BLOCK_TYPE": "DNSBL",
				"PFB_GROUP": "Ads, \"all\"", "PFB_EVALUATED": "example", "PFB_FEED": "Easy", "PFB_QTYPE": "A", "PFB_TRANSPORT": "DoT",
				"PFB_LISTENER": "192.168.89.1", "PFB_LISTENER_INTERFACE": "B\u00fcro",
				"MESSAGE": `Blocked ads.example (A) for 192.168.89.15: group Ads, "all", feed Easy`}},
		"a block by a Group Policy": {[]string{"DNSBL-python", "2026-07-01 14:00:00", "ads.example", "192.168.89.15", "Python", "DNSBL", "DNSBL_Policy", "example", "", "+", "A", "DoT", "", "", "p1"},
			journaltest.Entry{"PFB_KIND": "dnsbl", "PFB_ACTION": "block", "PFB_REPEAT": "0", "PFB_QNAME": "ads.example", "PFB_CLIENT": "192.168.89.15", "PFB_BLOCK_TYPE": "DNSBL",
				"PFB_GROUP": "DNSBL_Policy", "PFB_EVALUATED": "example", "PFB_QTYPE": "A", "PFB_TRANSPORT": "DoT", "PFB_POLICY": "p1",
				"MESSAGE": `Blocked ads.example (A) for 192.168.89.15: group DNSBL_Policy`}},
		"a reply a Group Policy permits": {[]string{"DNS-reply", "2026-07-01 14:00:00", "reply", "A", "A", "300", "www.example", "192.168.89.15", "192.0.2.1", "unk", "DoH", "", "", "p1", "permit", ".example"},
			journaltest.Entry{"PFB_KIND": "dns_reply", "PFB_REPLY_FROM": "reply", "PFB_QTYPE": "A", "PFB_ANSWER_TYPE": "A", "PFB_TTL": "300", "PFB_QNAME": "www.example",
				"PFB_CLIENT": "192.168.89.15", "PFB_ANSWER": "192.0.2.1", "PFB_TRANSPORT": "DoH", "PFB_POLICY": "p1", "PFB_POLICY_ACTION": "permit", "PFB_POLICY_RULE": ".example",
				"MESSAGE": "Answered www.example (A) for 192.168.89.15: 192.0.2.1"}},
		"a reply of a name that Baseline permits over a block": {[]string{"DNS-reply", "2026-07-01 14:00:00", "reply", "A", "A", "300", "www.example", "192.168.89.15", "192.0.2.1", "unk", "DoH", "", "", "", "permit", ".example", "Easy", "Ads", "www.example"},
			journaltest.Entry{"PFB_KIND": "dns_reply", "PFB_REPLY_FROM": "reply", "PFB_QTYPE": "A", "PFB_ANSWER_TYPE": "A", "PFB_TTL": "300", "PFB_QNAME": "www.example",
				"PFB_CLIENT": "192.168.89.15", "PFB_ANSWER": "192.0.2.1", "PFB_TRANSPORT": "DoH", "PFB_POLICY_ACTION": "permit", "PFB_POLICY_RULE": ".example",
				"PFB_FEED": "Easy", "PFB_GROUP": "Ads", "PFB_EVALUATED": "www.example", "MESSAGE": "Answered www.example (A) for 192.168.89.15: 192.0.2.1"}},
		"a repeat, little known": {[]string{"DNSBL-python", "2026-07-01 14:00:00", "a\nPFB_GROUP=x", "127.0.0.1", "Python", "TLD", "", "a", "", "-", "AAAA", "Unknown", "", ""},
			journaltest.Entry{"PFB_KIND": "dnsbl", "PFB_ACTION": "block", "PFB_REPEAT": "1", "PFB_QNAME": `a\x0aPFB_GROUP=x`, "PFB_CLIENT": "127.0.0.1", "PFB_BLOCK_TYPE": "TLD",
				"PFB_EVALUATED": "a", "PFB_QTYPE": "AAAA", "MESSAGE": `Blocked a\x0aPFB_GROUP=x (AAAA) for 127.0.0.1`}},
		"an alert": {[]string{"DNSBL-python", "2026-07-01 14:00:00", "xn--a", "192.168.89.15", "Python", "Homoglyph_Alert", "IDN", "a|b", "Conf", "+", "A", "UDP", "", ""},
			journaltest.Entry{"PFB_KIND": "dnsbl", "PFB_ACTION": "alert", "PFB_REPEAT": "0", "PFB_QNAME": "xn--a", "PFB_CLIENT": "192.168.89.15", "PFB_BLOCK_TYPE": "Homoglyph_Alert",
				"PFB_GROUP": "IDN", "PFB_EVALUATED": "a|b", "PFB_FEED": "Conf", "PFB_QTYPE": "A", "PFB_TRANSPORT": "UDP",
				"MESSAGE": "Allowed the lookalike name xn--a (A) for 192.168.89.15: group IDN, feed Conf"}},
		"a reply": {[]string{"DNS-reply", "2026-07-01 14:00:00", "cache", "A", "CNAME", "300", "www.example", "192.168.89.15", "192.0.2.1", "US", "DoH", "192.168.89.1", "LAN"},
			journaltest.Entry{"PFB_KIND": "dns_reply", "PFB_REPLY_FROM": "cache", "PFB_QTYPE": "A", "PFB_ANSWER_TYPE": "CNAME", "PFB_TTL": "300", "PFB_QNAME": "www.example",
				"PFB_CLIENT": "192.168.89.15", "PFB_ANSWER": "192.0.2.1", "PFB_COUNTRY": "US", "PFB_TRANSPORT": "DoH", "PFB_LISTENER": "192.168.89.1",
				"PFB_LISTENER_INTERFACE": "LAN", "MESSAGE": "Answered www.example (A) for 192.168.89.15: 192.0.2.1"}},
		"a reply, little known": {[]string{"DNS-reply", "2026-07-01 14:00:00", "servfail", "A", "Unknown", "Unk", "www.example", "192.168.89.15", "Unknown", "unk", "Unknown", "", ""},
			journaltest.Entry{"PFB_KIND": "dns_reply", "PFB_REPLY_FROM": "servfail", "PFB_QTYPE": "A", "PFB_QNAME": "www.example", "PFB_CLIENT": "192.168.89.15",
				"MESSAGE": "Answered www.example (A) for 192.168.89.15"}},
		"a reply to a query for the root": {[]string{"DNS-reply", "2026-07-01 14:00:00", "reply", "SOA", "SOA", "60", "Unknown", "192.168.89.15", "SOA", "unk", "UDP", "", ""},
			journaltest.Entry{"PFB_KIND": "dns_reply", "PFB_REPLY_FROM": "reply", "PFB_QTYPE": "SOA", "PFB_ANSWER_TYPE": "SOA", "PFB_TTL": "60", "PFB_CLIENT": "192.168.89.15",
				"PFB_ANSWER": "SOA", "PFB_TRANSPORT": "UDP", "MESSAGE": "Answered a query without a name (SOA) for 192.168.89.15: SOA"}},
		"a block without name and type": {[]string{"DNSBL-python", "2026-07-01 14:00:00", "Unknown", "192.168.89.15", "Python", "DNSBL", "G", "x", "", "+", "Unknown", "UDP", "", ""},
			journaltest.Entry{"PFB_KIND": "dnsbl", "PFB_ACTION": "block", "PFB_REPEAT": "0", "PFB_CLIENT": "192.168.89.15", "PFB_BLOCK_TYPE": "DNSBL", "PFB_GROUP": "G",
				"PFB_EVALUATED": "x", "PFB_TRANSPORT": "UDP", "MESSAGE": "Blocked a query without a name for 192.168.89.15: group G"}},
	} {
		t.Run(what, func(t *testing.T) {
			c.want["PFB_TIME"] = "2026-07-01T12:00:00.25Z"
			write("", c.columns)
			wantEntry(t, journal.Next(), c.want)
		})
	}
}
