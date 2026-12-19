package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Issue #4388: the last good addresses of the SafeSearch targets outlive a Core restart in <state>/safesearch-addresses.json. A
// target that does not resolve is answered with the address read from it; one that does has its addresses saved there.
func TestSafeSearchIsAnsweredWithTheLastGoodAddressKeptAcrossARestart(t *testing.T) {
	dir := scratchDir(t)
	set := blockingSet("blocked.example")
	set.SafeSearch = []dnsbl.SafeSearch{{Host: "down.example", A: "cname", AAAA: "safe.fail.example"},
		{Host: "up.example", A: "cname", AAAA: "safe.up.example"}}
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	file := filepath.Join(dir, "state", "safesearch-addresses.json")
	replaceFile(t, file, `{"safe.fail.example":{"v4":"198.51.100.7","v6":"2001:db8::7"}}`, 0o600)

	h := startDNSCore(t, dir, nil)

	for qtype, want := range map[dnsmessage.Type]string{dnsmessage.TypeA: "198.51.100.7", dnsmessage.TypeAAAA: "2001:db8::7"} {
		if got := h.ask("down.example", qtype); !slices.Equal(got, []netip.Addr{netip.MustParseAddr(want)}) {
			t.Errorf("%v of a SafeSearch name whose target does not resolve: %v, want its last good address %s", qtype, got, want)
		}
	}
	type addrs struct{ V4, V6 string }
	saved := func() (m map[string]addrs) {
		b, _ := os.ReadFile(file)
		_ = json.Unmarshal(b, &m)
		return m
	}
	waitFor(t, func() bool { return saved()["safe.up.example"] == addrs{upstreamA.String(), upstreamAAAA.String()} })
	if got := saved()["safe.fail.example"]; got != (addrs{"198.51.100.7", "2001:db8::7"}) {
		t.Errorf("a target that no longer resolves is saved as %v: its last good addresses are lost", got)
	}
}

// Issue #4388: a reload, which may serve another SafeSearch table, resolves its targets at once, not at the next 15-minute tick.
func TestAReloadResolvesTheSafeSearchTargetsOfTheNewTable(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	set := blockingSet("blocked.example")
	set.SafeSearch = []dnsbl.SafeSearch{{Host: "new.example", A: "cname", AAAA: "safe.new.example"}}
	writeSnapshot(t, filepath.Join(r.state, "dnsbl.snapshot"), set)
	if !r.dns.gateway.Reload(nil) {
		t.Fatal("no decider took the reload")
	}
	waitFor(t, func() bool {
		b, _ := os.ReadFile(filepath.Join(r.state, "safesearch-addresses.json"))
		return strings.Contains(string(b), `"safe.new.example":{"v4":"`+upstreamA.String()+`"`)
	})
}

// Issue #5031: a target that answers too late for a query has its address updated for the next one.
func TestASafeSearchAddressThatComesTooLateAnswersTheNextQuery(t *testing.T) {
	dir := scratchDir(t)
	set := blockingSet("blocked.example")
	set.SafeSearch = []dnsbl.SafeSearch{{Host: "late.example", A: "cname", AAAA: "safe.slow.example"}}
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	replaceFile(t, filepath.Join(dir, "state", "safesearch-addresses.json"), `{"safe.slow.example":{"v4":"198.51.100.7"}}`, 0o600)
	h := startDNSCore(t, dir, nil)

	var got []netip.Addr
	ask := func() bool {
		got = h.ask("late.example", dnsmessage.TypeA)
		return slices.Equal(got, []netip.Addr{upstreamA})
	}
	if ask() || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.7")}) {
		t.Fatalf("the first query is answered %v, want the last good address", got)
	}
	waitFor(t, ask)
}
