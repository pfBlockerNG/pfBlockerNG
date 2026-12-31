package decider

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6607, #6608): one DNS Reply row for one query
// GIVEN a Baseline with a block, a Permit, No AAAA and SafeSearch, a policy with SafeSearch, DNS Reply Logging and the resolver's counter on
// WHEN a client of Baseline, one of the policy and the firewall itself, over IPv4 and IPv6, ask for names twice
// THEN each reply that is not a block's has one row and a block's has its DNSBL row alone, the firewall's own have the type
// resolver, and every query is counted once, but for the firewall's own that no block answers.
func TestEveryReplyHasOneRow(t *testing.T) {
	safeSearch := []dnsbl.SafeSearch{
		{Host: "own.example", A: "192.0.2.90", List: "safesearch"},
		{Host: "both.example", A: "192.0.2.91", AAAA: "2001:db8::91", List: "safesearch"},
		{Host: "doh.example", A: "nxdomain", List: "doh"},
		{Host: "cname.example", A: "cname", AAAA: "safe.example", List: "safesearch"},
	}
	b := baseline("ads.example")
	b.noAAAA("v4.example")
	b.permits("good.example")
	b.set.SafeSearch = safeSearch
	b.with(kid, layer("p.kid", nil, func(l *Layer) {
		l.Set.SafeSearch = safeSearch
		l.DNS["safeSearch"] = true
	}))
	f := b.open(t)
	queue := make(chan dbTask, 8)
	worker := f.module.dbWorker.Swap(newDbWorker(f.module, queue))
	t.Cleanup(func() { f.module.dbWorker.Store(worker) }) // which Close stops
	f.module.sqlite3ResolverCon.Store(true)
	for _, c := range []struct {
		client, kind string
		counted      int
		policy       string
	}{
		{other, "reply", 1, ""},
		{kid, "reply", 1, ",p.kid,safesearch,"},
		{"127.0.0.1", "resolver", 0, ""},
		{"::1", "resolver", 0, ""},
	} {
		for _, q := range []struct {
			name, answer string
			qtype        uint16
			safeSearch   bool
		}{
			{"own.example", "192.0.2.90", RR_TYPE_A, true},
			{"Own.Example", "192.0.2.90", RR_TYPE_A, true},
			{"own.example", "SOA", RR_TYPE_AAAA, true},
			{"both.example", "2001:db8::91", RR_TYPE_AAAA, true},
			{"doh.example", "NXDOMAIN", RR_TYPE_A, true},
			{"cname.example", real, RR_TYPE_A, true},
			{"free.example", real, RR_TYPE_A, false},
			{"good.example", real, RR_TYPE_A, false},
			{"v4.example", "noAAAA", RR_TYPE_AAAA, false},
			{"ads.example", "", RR_TYPE_A, false},
		} {
			for _, round := range []string{"first", "again"} {
				start, answer, end, counted := "DNS-reply,"+c.kind+",", ","+q.name+","+c.client+","+q.answer+",", ",em0", c.counted
				if q.safeSearch && c.policy != "" {
					end += c.policy + strings.ToLower(q.name)
				}
				if q.answer == "" { // blocked
					start, answer, end, counted = "DNSBL-python,", q.name+","+c.client+",", "", 1
				}
				rows := rowsOf(t, b, f, c.client, q.name, q.qtype)
				if len(rows) != 1 || !strings.HasPrefix(rows[0], start) || !strings.Contains(rows[0], answer) || !strings.HasSuffix(rows[0], end) {
					t.Errorf("%s asks %s (type %d), %s: %q, want one row %s...%s...%s", c.client, q.name, q.qtype, round, rows, start, answer, end)
				}
				if len(queue) != counted {
					t.Errorf("%s asks %s (type %d), %s: counted %d times, want %d", c.client, q.name, q.qtype, round, len(queue), counted)
				}
				for len(queue) > 0 {
					<-queue
				}
			}
		}
	}
	f.module.snapshot.Load().settings.pythonReply = false // the counter does not need the log
	for _, client := range []string{other, kid} {
		for _, name := range []string{"free.example", "good.example", "own.example", "cname.example"} {
			if rows := rowsOf(t, b, f, client, name, RR_TYPE_A); len(rows) != 0 || len(queue) != 1 {
				t.Errorf("without DNS Reply Logging, %s asks %s: %q, counted %d times, want no row and 1", client, name, rows, len(queue))
			}
			for len(queue) > 0 {
				<-queue
			}
		}
	}
}

// Scenario (#6608): events that follow the reply add no row to a query of the firewall itself
// GIVEN DNS Reply Logging, with DNSBL on and with DNSBL off
// WHEN the firewall asks for a name that Unbound answers with SERVFAIL, readable or not, and for one that begins as a control command does
// THEN each has one row, and a client's SERVFAIL keeps its two: the reply and the failure.
func TestTheFirewallsQueryHasOneRowWhateverFollowsTheReply(t *testing.T) {
	b := baseline()
	on := b.open(t)
	off, offRows := replyLogRows(t, "")
	for mode, f := range map[string]*Frontend{"DNSBL on": on, "DNSBL off": off} {
		for _, c := range []struct {
			name, answer string
			reply        func([]byte) []byte
			client       int // the rows of a client, 0 where they are not asked for
		}{
			{"broken.example", "ServFail", func(wire []byte) []byte { return replyTo(t, wire, RCODE_SERVFAIL) }, 2},
			{"cut.example", "ServFail", func(wire []byte) []byte { return replyTo(t, wire, RCODE_SERVFAIL)[:14] }, 0},
			{"python_control.example.net", real, upstream(t), 0},
		} {
			for client, want := range map[string]int{"127.0.0.1": 1, "::1": 1, other: c.client} {
				if want == 0 {
					continue
				}
				b.rows, *offRows = nil, nil
				f.Resolve(qtypeWire(t, c.name+".", RR_TYPE_A), client, c.reply, "UDP", "192.0.2.1", "em0")
				rows := append(b.rows, *offRows...)
				if len(rows) != want || !strings.Contains(rows[0], ","+c.name+","+client+","+c.answer+",") {
					t.Errorf("%s, %s asks %s: %q, want %d with %s", mode, client, c.name, rows, want, c.answer)
				}
				if client != other && !strings.Contains(strings.Join(rows, ""), ",resolver,") {
					t.Errorf("%s, %s asks %s: %q, want the type resolver", mode, client, c.name, rows)
				}
			}
		}
	}
}

// Scenario (#6607): a block after SafeSearch of Baseline has its own row alone
// GIVEN SafeSearch of Baseline that redirects a name to one whose alias Baseline blocks, and CNAME Validation
// WHEN a client asks for the name
// THEN there is a DNSBL row and no DNS Reply row.
func TestABlockAfterSafeSearchOfBaselineHasItsOwnRowAlone(t *testing.T) {
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.set.SafeSearch = []dnsbl.SafeSearch{{Host: "cname.example", A: "cname", AAAA: "shop.example", List: "safesearch"}}
	if rows := rowsOf(t, b, b.open(t), other, "cname.example", RR_TYPE_A); len(rows) != 1 || !strings.HasPrefix(rows[0], "DNSBL-python,cname.example,") {
		t.Errorf("%q, want one DNSBL row", rows)
	}
}

// Scenario (#6608): an encrypted query from loopback is a client's, through a proxy on the firewall
// GIVEN DNS Reply Logging and the resolver's counter on
// WHEN a query arrives from a loopback address over each transport
// THEN one over plain DNS has the type resolver and is not counted, and an encrypted one has the type reply and is counted.
func TestAnEncryptedQueryFromLoopbackIsAClients(t *testing.T) {
	b := baseline()
	f := b.open(t)
	queue := make(chan dbTask, 8)
	worker := f.module.dbWorker.Swap(newDbWorker(f.module, queue))
	t.Cleanup(func() { f.module.dbWorker.Store(worker) }) // which Close stops
	f.module.sqlite3ResolverCon.Store(true)
	for transport, client := range map[string]bool{"UDP": false, "TCP": false, "DoT": true, "DoH": true, "DoQ": true} {
		for _, from := range []string{"127.0.0.1", "::1"} {
			b.rows = nil
			f.Resolve(qtypeWire(t, "free.example.", RR_TYPE_A), from, upstream(t), transport, "192.0.2.1", "em0")
			kind, counted := "resolver", 0
			if client {
				kind, counted = "reply", 1
			}
			if len(b.rows) != 1 || !strings.HasPrefix(b.rows[0], "DNS-reply,"+kind+",") || len(queue) != counted {
				t.Errorf("%s from %s: %q, counted %d times, want one row of type %s and %d", transport, from, b.rows, len(queue), kind, counted)
			}
			for len(queue) > 0 {
				<-queue
			}
		}
	}
}

// Scenario (#6608): the row of a control command does not depend on its spelling
// GIVEN the legacy control transport on
// WHEN the firewall sends a command in lower or in mixed case
// THEN it has one row, of the type resolver and with the name as asked.
func TestAControlCommandInAnyCaseHasARow(t *testing.T) {
	b := baseline()
	b.dns["control"], b.dns["controlLegacy"] = true, true
	f := b.open(t)
	for _, name := range []string{"python_control.enable", "Python_Control.enable"} {
		if rows := rowsOf(t, b, f, "127.0.0.1", name, RR_TYPE_TXT); len(rows) != 1 || !strings.HasPrefix(rows[0], "DNS-reply,resolver,") || !strings.Contains(rows[0], ","+name+",") {
			t.Errorf("%s: %q, want one row of type resolver with the name as asked", name, rows)
		}
	}
}

// Scenario: a proxy on the firewall does not give its clients the legacy control transport
// GIVEN the legacy control transport on, which takes commands from the firewall alone
// WHEN a command arrives from a loopback address over each transport
// THEN one over plain DNS is answered, and an encrypted one is a client's query, which goes to Unbound.
func TestAnEncryptedControlCommandIsAClientsQuery(t *testing.T) {
	b := baseline()
	b.dns["control"], b.dns["controlLegacy"] = true, true
	f := b.open(t)
	for transport, client := range map[string]bool{"UDP": false, "TCP": false, "DoT": true, "DoH": true, "DoQ": true} {
		for _, from := range []string{"127.0.0.1", "::1"} {
			asked := false
			f.Resolve(qtypeWire(t, "python_control.enable.", RR_TYPE_TXT), from, func(wire []byte) []byte {
				asked = true
				return replyTo(t, wire, RCODE_NXDOMAIN)
			}, transport, "192.0.2.1", "em0")
			if asked != client {
				t.Errorf("%s from %s: Unbound asked %t, want %t", transport, from, asked, client)
			}
		}
	}
}
