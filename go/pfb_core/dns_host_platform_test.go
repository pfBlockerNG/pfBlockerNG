package main

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
	v4.set(`[{"ip-address":"192.168.1.50","hostname":"laptop","state":0}]`, false)
	v6.set(`[{"ip-address":"fd00::50","hostname":"phone","state":0}]`, false)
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
	v4.set(`[{"ip-address":"192.168.1.50","hostname":"laptop","state":0},{"ip-address":"192.168.1.51","hostname":"tablet","state":0}]`, false)
	h.reconfigure()
	waitFor(t, answers("tablet.home.arpa", dnsmessage.TypeA, "192.168.1.51"))

	if got := h.ask("phone.home.arpa", dnsmessage.TypeAAAA); len(got) != 1 || got[0].String() != "fd00::50" {
		t.Errorf("with Kea's IPv6 family failing, phone.home.arpa AAAA = %v, want its last lease fd00::50", got)
	}
	if got := h.ask("laptop.home.arpa", dnsmessage.TypeA); len(got) != 1 || got[0].String() != "192.168.1.50" {
		t.Errorf("laptop.home.arpa A = %v, want 192.168.1.50", got)
	}
}
