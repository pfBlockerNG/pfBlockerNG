package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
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
