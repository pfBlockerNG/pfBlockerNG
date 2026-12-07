// pfB-DNS keeps serving Kea's leases last read when a read fails (#4419): per address family, until Kea's paths change.
package main

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

const keaBusy = `{"result":1,"text":"busy"}`

// keaLease is a lease command's reply holding one lease of host at addr.
func keaLease(host, addr string) string {
	return `{"result":0,"arguments":{"leases":[{"ip-address":"` + addr + `","hostname":"` + host + `","state":0}]}}`
}

// scriptedKea is a Kea control socket at path that answers its n-th command (from 1) with reply(n) and closes the connection; the
// count of commands it took is returned.
func scriptedKea(t *testing.T, path string, reply func(n int32) string) *atomic.Int32 {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var calls atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 256)
			if _, err := c.Read(buf); err == nil {
				_, _ = c.Write([]byte(reply(calls.Add(1))))
			}
			_ = c.Close()
		}
	}()
	return &calls
}

// leaseCore is Core serving pfB-DNS for the lease scenarios; setKea gives the platform's data new Kea paths.
type leaseCore struct {
	*dnsHost
	asked *atomic.Int32 // queries the upstream took
	port  int
	up    string
}

// leasesHost starts Core with pfB-DNS in Standalone mode, the System domain home.arpa, a plain upstream that answers every A with
// 192.0.2.99, and kea as the platform's Kea paths; it returns once the gateway serves the leases first read.
func leasesHost(t *testing.T, kea map[string]any) *leaseCore {
	t.Helper()
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	up, asked := plainUpstream(t)
	c := &leaseCore{dnsHost: startDNSCoreOff(t, dir, nil, map[string]any{"mode": "standalone"}), asked: asked, port: freeDNSPort(t), up: up}
	c.setKea(kea)
	c.reconfigure()
	c.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(c.port)).String()
	c.settled()
	return c
}

func (c *leaseCore) setKea(kea map[string]any) {
	c.t.Helper()
	writeFacts(c.t, c.adapter, c.port, fakeResolver(c.t), map[string]any{
		"system": map[string]any{"domain": "home.arpa", "servers": []any{map[string]any{"address": c.up}}},
		"kea":    kea})
}

// settled sends two reconfigures: pfB-DNS works one change at a time, and each reconfigure reads Kea's leases again after it
// configures, so after the second one every read the first started is served and logged.
func (c *leaseCore) settled() {
	c.t.Helper()
	c.reconfigure()
	c.reconfigure()
}

func (c *leaseCore) wantAddr(name string, qtype dnsmessage.Type, want string) {
	c.t.Helper()
	got := c.ask(name, qtype)
	if len(got) != 1 || got[0].String() != want {
		c.t.Errorf("%s %v = %v, want %s", name, qtype, got, want)
	}
}

// kea is a scripted Kea socket that answers ok until fail is set, then fallback.
func kea(t *testing.T, path, ok, fallback string, fail *atomic.Bool) string {
	t.Helper()
	scriptedKea(t, path, func(int32) string {
		if fail.Load() {
			return fallback
		}
		return ok
	})
	return path
}

// Scenario (#4419): Given Kea answered with printer's lease, When every later read answers busy, Then printer.home.arpa still
// answers from the leases last read, the upstream is never asked, and the failure is logged once, not on every read.
func TestAFailedLeaseReadKeepsTheLeasesLastRead(t *testing.T) {
	dir := t.TempDir()
	var fail atomic.Bool
	c := leasesHost(t, map[string]any{"socket4": kea(t, filepath.Join(dir, "kea4.sock"), keaLease("printer", "192.168.1.50"), keaBusy, &fail)})
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")

	fail.Store(true)
	c.settled()
	c.settled()

	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")
	if n := c.asked.Load(); n != 0 {
		t.Errorf("a lease name reached the upstream %d times, want never", n)
	}
	if n := strings.Count(c.stderr.String(), "leases cannot be read"); n != 1 {
		t.Errorf("four failed reads were logged %d times, want once; Core's log:\n%s", n, c.stderr.String())
	}
}

// Scenario (#4419): Given both families answered, When IPv4 answers busy while IPv6 answers a new lease, Then the IPv4 name keeps
// its last lease, the IPv6 name answers its new one, and the IPv4 failure is logged.
func TestAFamilyThatFailsKeepsItsOwnLeasesWhileTheOtherAnswers(t *testing.T) {
	dir := t.TempDir()
	var fail atomic.Bool
	c := leasesHost(t, map[string]any{
		"socket4": kea(t, filepath.Join(dir, "kea4.sock"), keaLease("printer", "192.168.1.50"), keaBusy, &fail),
		"socket6": kea(t, filepath.Join(dir, "kea6.sock"), keaLease("phone", "fd00::5"), keaLease("phone", "fd00::6"), &fail)})
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")
	c.wantAddr("phone.home.arpa", dnsmessage.TypeAAAA, "fd00::5")

	fail.Store(true)
	c.settled()

	c.wantAddr("phone.home.arpa", dnsmessage.TypeAAAA, "fd00::6")
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")
	if !strings.Contains(c.stderr.String(), "IPv4 leases cannot be read") {
		t.Errorf("the IPv4 failure was not logged; Core's log:\n%s", c.stderr.String())
	}
}

// Scenario (#4419): Given both families answered, When Kea's IPv4 socket path changes and both families then fail, Then IPv6
// keeps its last leases and IPv4's, read from the old path, are no longer served (the upstream answers the name).
func TestLeasesLastReadFromAnOldKeaPathAreDropped(t *testing.T) {
	dir := t.TempDir()
	var fail atomic.Bool
	sock6 := kea(t, filepath.Join(dir, "kea6.sock"), keaLease("phone", "fd00::5"), keaBusy, &fail)
	c := leasesHost(t, map[string]any{
		"socket4": kea(t, filepath.Join(dir, "kea4.sock"), keaLease("printer", "192.168.1.50"), keaBusy, &fail), "socket6": sock6})
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")
	c.wantAddr("phone.home.arpa", dnsmessage.TypeAAAA, "fd00::5")

	fail.Store(true)
	c.setKea(map[string]any{"socket4": kea(t, filepath.Join(dir, "kea4-new.sock"), keaBusy, keaBusy, &fail), "socket6": sock6})
	c.settled()

	c.wantAddr("phone.home.arpa", dnsmessage.TypeAAAA, "fd00::5")
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.0.2.99")
}

// Scenario (guard, #4419): Given a good read, When Kea answers "no leases" (result 3), Then the name is no longer served: the
// leases last read never mask a real empty answer.
func TestKeasNoLeasesAnswerClearsTheNames(t *testing.T) {
	dir := t.TempDir()
	var fail atomic.Bool
	c := leasesHost(t, map[string]any{"socket4": kea(t, filepath.Join(dir, "kea4.sock"), keaLease("printer", "192.168.1.50"),
		`{"result":3,"text":"0 IPv4 lease(s) found."}`, &fail)})
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")

	fail.Store(true)
	c.settled()

	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.0.2.99")
}

// Scenario (guard, #4419): Given a good read, When lease registration is turned off (the platform sends kea: {}), Then the name
// is no longer served.
func TestLeaseRegistrationOffClearsTheNames(t *testing.T) {
	dir := t.TempDir()
	var fail atomic.Bool
	c := leasesHost(t, map[string]any{"socket4": kea(t, filepath.Join(dir, "kea4.sock"), keaLease("printer", "192.168.1.50"), keaBusy, &fail)})
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")

	c.setKea(map[string]any{})
	c.settled()

	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.0.2.99")
}
