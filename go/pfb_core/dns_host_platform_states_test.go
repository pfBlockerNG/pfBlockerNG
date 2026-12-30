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

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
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

	port := freeport.Get(t)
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

// Scenario (#4448, owner 2026-12-07): in Standalone mode with custom servers, empty facts still plan a listener on port 53, so only
// the first-read gate keeps pfB-DNS off Unbound's port while the first document cannot be read.
func TestStandalonePfbDNSServesNothingUntilTheFirstGoodDocument(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := &dnsHost{adapter: dnsAdapter(t, dnsReadReply(t, 1, nil,
		map[string]any{"mode": "standalone", "servers": "custom", "customServers": "normal 192.0.2.9"})), dir: dir}
	replaceFile(t, filepath.Join(h.adapter.dir, "facts.fail"), "the settings job exited 1", 0o600)
	o := &fakeOutpost{t: t, adapter: h.adapter}
	h.runningCore = startCore(t, dir, append(dnsPaths(t, dir), "--settings-backend-cmd", h.adapter.path, "--jobs-fd", o.jobs())...)

	waitFor(t, func() bool {
		return strings.Contains(h.stderr.String(), "pfB-DNS serves nothing until the platform's interfaces, resolver, system, overrides, dhcp.static can be read")
	})
	// the gateway is applied asynchronously: a gate that let it through shows within the window (about 50 ms where it was probed)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if st := h.dnsStatus(); strings.Contains(h.stderr.String(), "pfb_dns_gateway") || st.Outcome.State != "stopped" || st.Generation != 0 {
			t.Fatalf("standalone pfB-DNS applied its gateway without a good platform document: %+v\n%s", st, h.stderr.String())
		}
	}
}

// Scenario (#4448): Given pfB-DNS serving a host override, when the platform's facts can no longer be read, then each of their
// sections keeps its last good data: the override is still answered, and the failure is logged.
func TestAFailedSectionKeepsItsLastGoodData(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	port := freeport.Get(t)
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
	h := newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(io.Discard, "", 0))
	defer h.stop()
	waitFor(t, func() bool { return p.reads.Load() >= 3 })
}

// sayingPlatform is a platform whose document cannot be read, for the reason why, or has failed interfaces while why is ""; it counts the reads.
type sayingPlatform struct {
	fileDNS
	why   atomic.Value
	reads atomic.Int32
}

func (p *sayingPlatform) Platform(context.Context) (json.RawMessage, error) {
	defer p.reads.Add(1)
	if why := p.why.Load().(string); why != "" {
		return nil, errors.New(why)
	}
	return json.RawMessage(`{"version":1,"dns":{"interfaces":{"state":"failed","reason":"not yet"}}}`), nil
}

// Scenario (#6559): a platform document that cannot be read may stay so, as on a box without a DNS service, and must not fill the log.
//
// Given a document that cannot be read, when Core reads it again and again, then the log has one line for each run of the same reason,
// however many reads failed for it, and one more when a read fails after one that worked.
func TestAnUnreadablePlatformDocumentIsLoggedOncePerReason(t *testing.T) {
	defer func(d time.Duration) { dnsPlatformRetry = d }(dnsPlatformRetry)
	dnsPlatformRetry = time.Millisecond
	p, out := &sayingPlatform{}, &syncBuffer{}
	p.why.Store("no such file")
	h := newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(out, "", 0))
	defer h.stop()
	want := 0
	for _, why := range []string{"no such file", "permission denied", "", "permission denied"} {
		p.why.Store(why)
		before := p.reads.Load()
		h.tell(func(w *wants) { w.config = true }) // after a read that worked, nothing else has the document read
		if why == "" {
			waitFor(t, func() bool { return strings.Contains(out.String(), "pfB-DNS serves nothing until") })
			continue
		}
		waitFor(t, func() bool { return p.reads.Load() >= before+5 }) // the fourth of them, and its line, are done
		if want++; strings.Count(out.String(), noPlatformLog) != want {
			t.Fatalf("after 5 failed reads, the last for %q, the log is\n%s\nwant %d lines of the document", why, out.String(), want)
		}
	}
}

// Scenario (#4448, owner 2026-12-07): a DHCP server that cannot be read never holds DNS back. Given a platform whose first
// document gives every section but Kea's IPv4 leases, pfB-DNS takes over and serves.
func TestAFailingDHCPServerNeverHoldsDNSBack(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := &dnsHost{adapter: dnsAdapter(t, dnsReadReply(t, 1, nil, nil)), dir: dir}
	k := &fakeKea{}
	k.set(`[]`, true)
	port := freeport.Get(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"kea": map[string]any{"socket4": keaSocket(t, filepath.Join(dir, "kea4.sock"), k)}})
	o := &fakeOutpost{t: t, adapter: h.adapter}
	h.runningCore = startCore(t, dir, append(dnsPaths(t, dir), "--settings-backend-cmd", h.adapter.path, "--jobs-fd", o.jobs())...)

	waitFor(t, h.ready)
	if !strings.Contains(h.stderr.String(), "dhcp.leases.v4: kea lease4-get-all: lease database unavailable") {
		t.Error("the failed lease family was not logged")
	}
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if !h.forwarded("free.example") {
		t.Error("with Kea's IPv4 family failing, free.example is not forwarded")
	}
}

// Scenario (#4448): the upstream check reads the platform itself; while the platform's facts cannot be read, it answers
// unavailable and names the sections.
func TestTheUpstreamCheckIsUnavailableWhileThePlatformCannotBeRead(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	replaceFile(t, filepath.Join(h.adapter.dir, "facts.fail"), "the settings job exited 1", 0o600)

	got := h.post("CheckUpstreamServers", `{}`)
	wantError(t, got, 503, "unavailable")
	if !strings.Contains(string(got.body), "interfaces, resolver, system, overrides, dhcp.static cannot be read") {
		t.Errorf("CheckUpstreamServers = %s, want the unread sections named", got.body)
	}
}

// Scenario (#4448): failed reads that come one after another keep one retry pending, not one each: the driver is asked about once
// per retry delay however often pfB-DNS was told to read it.
func TestFailedPlatformReadsKeepOneRetry(t *testing.T) {
	defer func(d time.Duration) { dnsPlatformRetry = d }(dnsPlatformRetry)
	dnsPlatformRetry = 20 * time.Millisecond
	p := &countingPlatform{}
	h := newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(io.Discard, "", 0))
	defer h.stop()
	for range 10 {
		before := p.reads.Load()
		h.tell(func(w *wants) { w.config = true })
		waitFor(t, func() bool { return p.reads.Load() > before })
	}
	before := p.reads.Load()
	time.Sleep(200 * time.Millisecond)
	if n := p.reads.Load() - before; n > 40 {
		t.Errorf("%d reads in 200ms with a 20ms retry, want about 10: the retries piled up", n)
	}
}

// Scenario (#4448): Given pfB-DNS serving by the platform's ACL, when the ACL can no longer be walked, then its last good rows stay
// in force and a settings change still reaches the gateway: a failed acls section neither opens pfB-DNS nor holds it back.
func TestAFailedACLKeepsItsLastGoodRows(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	writeACLs(t, h.adapter, `{"state":"loaded","rows":[{"netblock":"127.0.0.1/32","action":"refuse"}]}`)
	h.reconfigure()
	if got := h.rcode("udp", "free.example"); got != dnsmessage.RCodeRefused {
		t.Fatalf("before: free.example = %v, want %v", got, dnsmessage.RCodeRefused)
	}

	writeACLs(t, h.adapter, `{"state":"failed","reason":"the Resolver's access control cannot be read"}`)
	h.reconfigure() // a settings change: it is applied, as the generation the status reports shows

	if got := h.rcode("udp", "free.example"); got != dnsmessage.RCodeRefused {
		t.Errorf("with the ACL failing, free.example = %v, want %v by the last good rows", got, dnsmessage.RCodeRefused)
	}
	if !strings.Contains(h.stderr.String(), "pfB-DNS: the platform cannot give acls: the Resolver's access control cannot be read") {
		t.Error("the failed acls section was not logged")
	}
}
