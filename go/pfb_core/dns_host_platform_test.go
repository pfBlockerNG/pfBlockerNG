package main

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#4448): the platform's PlatformChanged has Core read the platform document again: a new Listen Port is served.
func TestPlatformChangedServesTheNewPlatformData(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)

	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)

	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "listening udp+tcp "+want) })
	h.addr = want
	waitFor(t, h.ready)
	if !h.forwarded("free.example") {
		t.Errorf("on the new port %s free.example is not forwarded", want)
	}
}

// fakeKea is one address family's Kea control socket: every lease-get-all is answered with the leases set, or with an error
// result once failing.
type fakeKea struct {
	mu      sync.Mutex
	leases  string // the reply's arguments.leases, a JSON array
	failing bool
}

func (k *fakeKea) set(leases string, failing bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.leases, k.failing = leases, failing
}

// keaLease is one active lease as Kea's lease4-get-all or lease6-get-all holds it, renewed now and valid for valid.
func keaLease(addr, host string, valid time.Duration) string {
	return fmt.Sprintf(`{"ip-address":%q,"hostname":%q,"state":0,"cltt":%d,"valid-lft":%d}`, addr, host, time.Now().Unix(),
		int64(valid/time.Second))
}

// keaSocket serves k on a unix socket at path for the test's life.
func keaSocket(t *testing.T, path string, k *fakeKea) string {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Read(make([]byte, 4096)) // the command: one short JSON object
				k.mu.Lock()
				reply := `{"result":0,"text":"ok","arguments":{"leases":` + k.leases + `}}`
				if k.failing {
					reply = `{"result":1,"text":"lease database unavailable"}`
				}
				k.mu.Unlock()
				_, _ = c.Write([]byte(reply))
			}()
		}
	}()
	return path
}

// Scenario (#4448): Kea's two address families are read apart. Given both families' leases are served, when the IPv6 family
// stops answering while the IPv4 family gains a lease, then the new IPv4 lease is served and the IPv6 family keeps the leases it
// last gave: one family's failure never hides behind the other's records.
func TestAFailedKeaFamilyKeepsItsLastLeasesWhileTheOtherUpdates(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	v4, v6 := &fakeKea{}, &fakeKea{}
	v4.set(`[`+keaLease("192.168.1.50", "laptop", time.Hour)+`]`, false)
	v6.set(`[`+keaLease("fd00::50", "phone", time.Hour)+`]`, false)
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"system": map[string]any{"hostname": "fw", "domain": "home.arpa"},
		"kea": map[string]any{"socket4": keaSocket(t, filepath.Join(dir, "kea4.sock"), v4),
			"socket6": keaSocket(t, filepath.Join(dir, "kea6.sock"), v6)}})
	h.reconfigure()
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	answers := func(name string, qtype dnsmessage.Type, want string) func() bool {
		return func() bool { got := h.ask(name, qtype); return len(got) == 1 && got[0].String() == want }
	}
	waitFor(t, answers("laptop.home.arpa", dnsmessage.TypeA, "192.168.1.50"))
	waitFor(t, answers("phone.home.arpa", dnsmessage.TypeAAAA, "fd00::50"))

	v6.set(`[]`, true)
	v4.set(`[`+keaLease("192.168.1.50", "laptop", time.Hour)+`,`+keaLease("192.168.1.51", "tablet", time.Hour)+`]`, false)
	h.reconfigure()
	waitFor(t, answers("tablet.home.arpa", dnsmessage.TypeA, "192.168.1.51"))

	if got := h.ask("phone.home.arpa", dnsmessage.TypeAAAA); len(got) != 1 || got[0].String() != "fd00::50" {
		t.Errorf("with Kea's IPv6 family failing, phone.home.arpa AAAA = %v, want its last lease fd00::50", got)
	}
	if got := h.ask("laptop.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.50" {
		t.Errorf("laptop.home.arpa A = %v, want 192.168.1.50", got)
	}
}

// Scenario (#4538): a lease that a failed Kea family keeps is served until its own expiry, not after: once it passes, pfB-DNS
// stops answering its name with no new read of the platform, while the family's other kept lease and the other family's
// lease still answer.
func TestAKeptKeaLeaseIsNotServedPastItsOwnExpiry(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	v4, v6 := &fakeKea{}, &fakeKea{}
	const short = 8 * time.Second
	v4.set(`[`+keaLease("192.168.1.50", "laptop", time.Hour)+`]`, false)
	v6.set(`[`+keaLease("fd00::50", "phone", time.Hour)+`,`+keaLease("fd00::7", "tv", short)+`]`, false)
	tvExpires := time.Unix(time.Now().Unix(), 0).Add(short)
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"system": map[string]any{"hostname": "fw", "domain": "home.arpa"},
		"kea": map[string]any{"socket4": keaSocket(t, filepath.Join(dir, "kea4.sock"), v4),
			"socket6": keaSocket(t, filepath.Join(dir, "kea6.sock"), v6)}})
	h.reconfigure()
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	answers := func(name string, qtype dnsmessage.Type, want string) bool {
		got := h.ask(name, qtype)
		return len(got) == 1 && got[0].String() == want
	}
	waitFor(t, func() bool { return answers("tv.home.arpa", dnsmessage.TypeAAAA, "fd00::7") })

	v6.set(`[]`, true)
	h.reconfigure()
	if !time.Now().Before(tvExpires) {
		t.Fatalf("the IPv6 family failed only after tv's lease expired at %v: the test cannot tell a kept lease apart", tvExpires)
	}
	if !answers("tv.home.arpa", dnsmessage.TypeAAAA, "fd00::7") {
		t.Fatalf("before its expiry, the kept tv.home.arpa AAAA = %v, want fd00::7", h.ask("tv.home.arpa", dnsmessage.TypeAAAA))
	}

	for answers("tv.home.arpa", dnsmessage.TypeAAAA, "fd00::7") {
		if time.Now().After(tvExpires.Add(watchdog)) {
			t.Fatalf("tv.home.arpa AAAA is still fd00::7 %v after its lease expired, want its name no longer served", watchdog)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.ask("phone.home.arpa", dnsmessage.TypeAAAA); len(got) != 1 || got[0].String() != "fd00::50" {
		t.Errorf("the kept phone.home.arpa AAAA = %v, want fd00::50: its lease has not expired", got)
	}
	if got := h.ask("laptop.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.50" {
		t.Errorf("laptop.home.arpa A = %v, want 192.168.1.50", got)
	}
}
