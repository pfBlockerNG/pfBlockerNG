package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// Scenario (#4448, owner 2026-12-07): Given a platform whose first document cannot give the interfaces, the Resolver, the system,
// the overrides or the static mappings, pfB-DNS takes nothing over: no listener is bound, and Unbound keeps its port. When a later
// document gives them, pfB-DNS serves.
func TestPfbDNSServesNothingUntilTheFirstGoodDocument(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := &dnsHost{adapter: dnsAdapter(t, dnsReadReply(t, 1, nil, nil)), dir: dir}
	replaceFile(t, filepath.Join(h.adapter.dir, "facts.fail"), "the settings job exited 1", 0o600)
	o := &fakeOutpost{t: t, adapter: h.adapter}
	h.runningCore = startCore(t, dir, append(dnsPaths(t, dir), "--settings-backend-cmd", h.adapter.path, "--jobs-fd", o.jobs())...)

	waitFor(t, func() bool {
		return strings.Contains(h.stderr.String(), "pfB-DNS serves nothing until the platform's interfaces, resolver, system, overrides, dhcp.static can be read")
	})
	if strings.Contains(h.stderr.String(), "listening udp+tcp") || h.ready() {
		t.Fatalf("pfB-DNS took over without a good platform document: ready %t", h.ready())
	}

	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)
	if err := os.Remove(filepath.Join(h.adapter.dir, "facts.fail")); err != nil {
		t.Fatal(err)
	}
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	waitFor(t, h.ready)
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if !h.forwarded("free.example") {
		t.Error("after a good document free.example is not forwarded")
	}
}

// Scenario (#4448): Given pfB-DNS serving a host override, when the platform's facts can no longer be read, then each of their
// sections keeps its last good data: the override is still answered, and the failure is logged.
func TestAFailedSectionKeepsItsLastGoodData(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"hostOverrides": []any{map[string]any{"host": "nas", "domain": "home.arpa", "addresses": []string{"192.168.1.10"}}}})
	h.reconfigure()
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if got := h.ask("nas.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.10" {
		t.Fatalf("before: nas.home.arpa = %v, want 192.168.1.10", got)
	}

	replaceFile(t, filepath.Join(h.adapter.dir, "facts.fail"), "the settings job exited 1", 0o600)
	h.reconfigure()

	if !strings.Contains(h.stderr.String(), "pfB-DNS: the platform cannot give interfaces: the settings job exited 1; ") {
		t.Error("the failed sections were not logged")
	}
	if got := h.ask("nas.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.10" {
		t.Errorf("with the facts failing, nas.home.arpa = %v, want its last good 192.168.1.10", got)
	}
}

// countingPlatform is a platform whose document can never be read; it counts the reads.
type countingPlatform struct {
	fileDNS
	reads atomic.Int32
}

func (p *countingPlatform) Platform(context.Context) (json.RawMessage, error) {
	p.reads.Add(1)
	return nil, errors.New("the driver does not answer")
}

// Scenario (#4448): a read of the platform document that fails is tried again by pfB-DNS itself, with no event from the driver.
func TestAFailedPlatformReadIsTriedAgain(t *testing.T) {
	defer func(d time.Duration) { dnsPlatformRetry = d }(dnsPlatformRetry)
	dnsPlatformRetry = time.Millisecond
	p := &countingPlatform{}
	h := newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, log.New(io.Discard, "", 0))
	defer h.stop()
	waitFor(t, func() bool { return p.reads.Load() >= 3 })
}
