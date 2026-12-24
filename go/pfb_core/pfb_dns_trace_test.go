package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// tracedClient is the clients' step and the answer of a trace.
func tracedClient(t *testing.T, tr dns.Trace) (dns.Segment, dns.TracedClient, dns.Answer) {
	t.Helper()
	for _, s := range tr.Segments {
		if s.ID == dns.SegmentClients {
			return s, s.Details.(dns.TracedClient), tr.Segments[len(tr.Segments)-1].Details.(dns.Answer)
		}
	}
	t.Fatalf("no clients' step in %+v", tr)
	panic("unreachable")
}

// Scenario (#4299): Core traces a query for a client at a time: its User, its policies and why the others do not apply, on both sides of a
// Schedule's boundary, and which of them decides.
func TestCoreTracesAClientAtATime(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	for _, id := range []string{"p.kids", "p.lan"} {
		dnsValues, policy := r.h.dnsSettings()
		r.layers = append(r.layers, decider.Layer{ID: id, DNS: dnsValues, Policy: policy, Deny: []string{"bad.example"}, Set: dnsbl.Set{BuiltinLogFlag: "1"}})
	}
	if err := r.save(strings.Replace(clientPolicies, `"policies":[`, `"policies":[{"id":"p.off","name":"Off","enabled":false,"userGroups":[{"group":"g.lan"}],"deny":[{"domain":"bad.example"}]},`, 1)); err != nil {
		t.Fatal(err)
	}
	r.update()
	kidMAC, unknownMAC := otherAddr, netip.MustParseAddr("203.0.113.77")
	r.becomes(kidMAC, working, "p.kids")

	skipped := func(ids ...string) (out []clientpolicy.Skipped) {
		for _, id := range ids {
			policy, why, _ := strings.Cut(id, " ")
			out = append(out, clientpolicy.Skipped{Policy: policy, Why: clientpolicy.Why(why)})
		}
		return out
	}
	for _, c := range []struct {
		client  netip.Addr
		at      time.Time
		user    string
		skipped []clientpolicy.Skipped
		policy  string // what blocks bad.example
		code    string
	}{
		{kidMAC, working, "Kid", skipped("p.off disabled", "p.lan not-in-group"), "p.kids", "policies"},
		{kidMAC, evening, "Kid", skipped("p.off disabled", "p.kids outside-schedule", "p.lan not-in-group"), "", "policies"},
		{console, time.Date(2026, 12, 18, 16, 59, 59, 0, time.UTC), "", skipped("p.off disabled", "p.lan not-in-group"), "p.kids", "mac_unknown"},
		{lan, evening, "", skipped("p.off disabled", "p.kids not-in-group"), "p.lan", "mac_unknown"},
		{unknownMAC, working, "", skipped("p.off disabled", "p.kids not-in-group", "p.lan not-in-group"), "", "mac_unknown"},
	} {
		tr, err := r.h.trace(t.Context(), dns.TraceQuery{Name: "bad.example", Client: c.client, NoUpstream: true}, c.at)
		if err != nil {
			t.Fatal(err)
		}
		step, who, answer := tracedClient(t, tr)
		if who.User != c.user || !reflect.DeepEqual(who.Skipped, c.skipped) || step.Code != c.code || answer.Policy != c.policy {
			t.Errorf("%s at %s: %s %+v, decided by %q", c.client, c.at, step.Code, who, answer.Policy)
		}
	}
	n := r.h.neighbours
	n.mu.Lock()
	defer n.mu.Unlock()
	if at, noted := n.absent[unknownMAC]; noted {
		t.Errorf("a trace noted at %s that a client is not there", at)
	}
}

// Scenario (#4299): a trace of now ends in the answer that a client gets, whether a policy of its own or Baseline blocks the name.
func TestCoresTraceEndsInTheClientsAnswer(t *testing.T) {
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil))
	dnsValues, policy := r.h.dnsSettings()
	r.layers = []decider.Layer{{ID: "p.own", DNS: dnsValues, Policy: policy, Deny: []string{"own.example"}, Set: dnsbl.Set{BuiltinLogFlag: "1"}}}
	if err := r.save(`{"policy/clients":{"userGroups":[{"id":"g","name":"G","networks":[{"network":"127.0.0.1"}]}],
 "policies":[{"id":"p.own","name":"Own","enabled":true,"userGroups":[{"group":"g"}],"deny":[{"domain":"own.example"}]}]}}`); err != nil {
		t.Fatal(err)
	}
	r.update()
	client := netip.MustParseAddr("127.0.0.1")
	r.becomes(client, working, "p.own")
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", r.port))
	}}
	for name, want := range map[string]string{"own.example": "p.own", "blocked.example": clientpolicy.Baseline} {
		ctx, cancel := context.WithTimeout(t.Context(), watchdog)
		live, lookupErr := resolver.LookupNetIP(ctx, "ip4", name+".")
		cancel()
		tr, err := r.h.trace(t.Context(), dns.TraceQuery{Name: name, Client: client}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, answer := tracedClient(t, tr); !reflect.DeepEqual(answer.Addresses, live) || answer.Policy != want {
			t.Errorf("%s: the trace ends in %+v, the client gets %v (%v)", name, answer, live, lookupErr)
		}
	}
}
