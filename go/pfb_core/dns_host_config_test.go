// Core configures pfB-DNS from its settings and the platform's DNS data (#4303, #4298): a settings notice or a platform event
// reconfigures it in Core's own process, latest first, without an API call ever waiting for the gateway.
package main

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// postAsync posts method in the background: its reply, or the error that ended it, arrives on the channel.
func (c *runningCore) postAsync(method, body string) <-chan reply {
	out := make(chan reply, 1)
	go func() {
		resp, err := c.client.Post("http://pfb-core/v1/"+method, "application/json", strings.NewReader(body))
		if err != nil {
			out <- reply{body: []byte(err.Error())}
			return
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		out <- reply{status: resp.StatusCode, body: got}
	}()
	return out
}

// holdSnapshot makes the snapshot file a FIFO: a boot of the gateway's decider waits on it until let returns.
func holdSnapshot(t *testing.T, path string) (let func()) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	let = sync.OnceFunc(func() { // the boot reads an empty file, which it refuses: it serves on without the DNSBL
		go func() {
			if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
				_ = f.Close()
			}
		}()
	})
	t.Cleanup(let)
	return let
}

// plainUpstream is a plain DNS upstream on loopback UDP that answers every A question with 192.0.2.99, TTL 300, and counts them.
func plainUpstream(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			asked.Add(1)
			m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
			if q.Questions[0].Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA,
					Class: dnsmessage.ClassINET, TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}}}}
			}
			if wire, err := m.Pack(); err == nil {
				_, _ = conn.WriteToUDP(wire, from)
			}
		}
	}()
	return conn.LocalAddr().String(), &asked
}

func (h *dnsHost) ready() bool {
	_, err := os.Stat(filepath.Join(h.dir, "ready"))
	return err == nil
}

// Scenario (#4303): Core serves pfB-DNS from its settings, with no pfB-DNS flag on its command line; a settings notice that turns it
// off, with the Resolver put back, stops it (ready file gone), and one that turns it on, the Resolver moved, starts it again.
func TestASettingsNoticeTurnsPfbDNSOffAndOnInCoresOwnProcess(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	if !h.ready() || !h.blocked("blocked-a.example") || !h.forwarded("free.example") {
		t.Fatalf("before: ready %t; want the snapshot served", h.ready())
	}

	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"pfbDnsEnabled": false}, nil))
	port, _ := strconv.Atoi(strings.Split(h.addr, ":")[1])
	upstream := fakeResolver(t)
	writeFacts(t, h.adapter, port, upstream, map[string]any{"resolver": map[string]any{"moved": false}})
	if got := h.post("SettingsChanged", `{}`); got.status != 200 {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	// pfB-DNS logs the stop after it removed its ready file and gave its sockets back to the Outpost
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "stopped: pfB-DNS serves nothing") })
	if h.ready() {
		t.Errorf("pfB-DNS turned off left its ready file")
	}
	if c, err := net.Dial("tcp", h.addr); err == nil {
		_ = c.Close()
		t.Errorf("pfB-DNS turned off still listens on %s", h.addr)
	}

	h.adapter.reply(dnsReadReply(t, 3, nil, nil))
	writeFacts(t, h.adapter, port, upstream, nil)
	if got := h.post("SettingsChanged", `{}`); got.status != 200 {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	waitFor(t, h.ready)
	waitFor(t, func() bool { return strings.Count(h.stderr.String(), "ready upstream ") == 2 })
	h.addr = lastListener(t, h.runningCore)
	if !h.blocked("blocked-a.example") {
		t.Errorf("turned on again: blocked-a.example is not blocked: %v", h.ask("blocked-a.example", dnsmessage.TypeA))
	}
}

// Scenario (#4303): a platform event (InterfacesChanged) has Core read the platform's data again: a new Listen Port is served.
func TestInterfacesChangedServesTheNewPlatformData(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)

	wantJSON(t, h.post("InterfacesChanged", `{}`), 200, `{}`)

	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "listening udp+tcp "+want) })
	h.addr = want
	waitFor(t, h.ready)
	if !h.forwarded("free.example") {
		t.Errorf("on the new port %s free.example is not forwarded", want)
	}
}

// Scenario (#4303): an API reply never waits for the gateway: a settings notice and an unlock that come while pfB-DNS boots are
// answered at once, and the gateway serves once its boot ends. With the Resolver moved, pfB-DNS turned off serves on without the
// DNSBL from Core's start (#4416); the notice that turns it on boots it again, with the DNSBL.
func TestTheAPIAnswersWhilePfbDNSBoots(t *testing.T) {
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	store := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(store), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, map[string]any{"pfbDnsEnabled": false}, "--resource-dir", store)
	let := holdSnapshot(t, h.snapshot)
	h.adapter.reply(dnsReadReply(t, 2, nil, nil))
	if got := h.post("SettingsChanged", `{}`); got.status != 200 {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	// the boot with the DNSBL waits on the held snapshot, so no start follows the second
	waitFor(t, func() bool { return strings.Count(h.stderr.String(), "starting pid") == 2 })

	h.adapter.reply(dnsReadReply(t, 3, map[string]any{"noAaaa": true}, nil))
	for _, call := range [][2]string{{"SettingsChanged", `{}`}, {"SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL"}]}`},
		{"InterfacesChanged", `{}`}, {"ClearDNSCache", `{"requestId":"c1"}`}} {
		select {
		case got := <-h.postAsync(call[0], call[1]):
			if got.status != 200 {
				t.Errorf("%s = %d %s, want 200", call[0], got.status, got.body)
			}
		case <-time.After(watchdog):
			t.Errorf("%s waited for the gateway's boot", call[0])
		}
	}
	let()
	waitFor(t, h.ready)
}

// Scenario (#4298): Standalone forwards to the System servers through the reply cache, which Clear cache empties, and
// answers a host override itself.
func TestStandaloneForwardsThroughTheCacheAndAnswersTheLocalRecords(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	up, asked := plainUpstream(t)
	upHost, upPort, _ := net.SplitHostPort(up)
	h := startDNSCoreOff(t, dir, nil, map[string]any{"mode": "standalone"})
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"system":        map[string]any{"hostname": "fw", "domain": "home.arpa", "servers": []any{map[string]any{"address": upHost + ":" + upPort}}},
		"hostOverrides": []any{map[string]any{"host": "nas", "domain": "home.arpa", "addresses": []string{"192.168.1.10"}}}})
	// Core may serve its start's data first (#4416): the gateway serves the data above once it reports the generation applied
	got := h.post("SettingsChanged", `{}`)
	var answer struct {
		DNSGeneration uint64 `json:"dnsGeneration"`
	}
	if got.status != 200 || json.Unmarshal(got.body, &answer) != nil || answer.DNSGeneration == 0 {
		t.Fatalf("SettingsChanged = %d %s, want a dnsGeneration", got.status, got.body)
	}
	waitFor(t, func() bool { g, ok := h.ctlGeneration(); return ok && g >= answer.DNSGeneration })
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()

	for range 2 {
		if got := h.ask("cached.example", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.0.2.99" {
			t.Fatalf("Standalone: cached.example = %v, want the upstream's 192.0.2.99", got)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("the upstream was asked %d times for one name asked twice, want once (cached)", asked.Load())
	}
	wantJSON(t, h.post("ClearDNSCache", `{"requestId":"c1"}`), 200, `{"cleared":true}`)
	h.ask("cached.example", dnsmessage.TypeA)
	if asked.Load() != 2 {
		t.Errorf("after Clear cache the upstream was asked %d times, want 2", asked.Load())
	}
	if got := h.ask("nas.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.10" {
		t.Errorf("the host override nas.home.arpa = %v, want 192.168.1.10 from the local records", got)
	}
	if asked.Load() != 2 {
		t.Errorf("a local name reached the upstream")
	}
}

// Scenario (#4416): a gateway that a reconfigure starts answers the host overrides from its first query, also while Kea's
// leases are still being read: the local records reach it before it serves, so a local name never reaches the upstream.
func TestARestartedGatewayAnswersTheLocalRecordsWhileKeasLeasesAreRead(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	up, asked := plainUpstream(t)
	h := startDNSCoreOff(t, dir, nil, map[string]any{"mode": "standalone"})
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "ready upstream ") })

	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"system":        map[string]any{"domain": "home.arpa", "servers": []any{map[string]any{"address": up}}},
		"hostOverrides": []any{map[string]any{"host": "nas", "domain": "home.arpa", "addresses": []string{"192.168.1.10"}}},
		"kea":           map[string]any{"socket4": silentSocket(t, filepath.Join(dir, "kea4.sock"))}})
	got := h.post("SettingsChanged", `{}`)
	var answer struct {
		DNSGeneration uint64 `json:"dnsGeneration"`
	}
	if got.status != 200 || json.Unmarshal(got.body, &answer) != nil || answer.DNSGeneration == 0 {
		t.Fatalf("SettingsChanged = %d %s, want a dnsGeneration", got.status, got.body)
	}
	waitFor(t, func() bool { g, ok := h.ctlGeneration(); return ok && g >= answer.DNSGeneration })
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()

	if got := h.ask("nas.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.10" {
		t.Errorf("the host override nas.home.arpa = %v, want 192.168.1.10 from the local records", got)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("a local name reached the upstream %d times, want never", n)
	}
}

// silentSocket is a unix socket at path that takes every connection and never answers, as a Kea that does not reply yet; the
// connections close with the test.
func silentSocket(t *testing.T, path string) string {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return path
}

// Scenario (#4298 comment 7303607216): in Unbound mode, while Unbound does not answer, pfB-DNS forwards to the System servers and
// files its notice through the notifications driver.
func TestUnboundModeFallsBackToTheSystemServersAndNotifies(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	up, _ := plainUpstream(t)
	dead, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	deadAddr := dead.LocalAddr().String()
	_ = dead.Close()
	h := startDNSCoreOff(t, dir, nil, nil)
	writeFacts(t, h.adapter, freeDNSPort(t), deadAddr, map[string]any{"system": map[string]any{"servers": []any{map[string]any{"address": up}}}})
	wantJSON(t, h.post("InterfacesChanged", `{}`), 200, `{}`)
	waitFor(t, func() bool {
		return strings.Contains(h.stderr.String(), "ready upstream 127.0.0.1:"+strings.Split(deadAddr, ":")[1])
	})
	h.addr = lastListener(t, h.runningCore)

	for i := range 4 {
		if got := h.ask("f"+string(rune('a'+i))+".example", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.0.2.99" {
			t.Fatalf("query %d with Unbound down = %v, want the System server's 192.0.2.99", i, got)
		}
	}
	waitFor(t, func() bool {
		b, _ := os.ReadFile(filepath.Join(h.adapter.dir, "notices"))
		return strings.Contains(string(b), "Unbound does not answer")
	})
}
