package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// writeACLs has the fake Outpost send section as the document's acls section (#4448): the rows the Outpost walks from the
// Resolver's config.
func writeACLs(t *testing.T, adapter *fakeAdapter, section string) {
	t.Helper()
	replaceFile(t, filepath.Join(adapter.dir, "acls"), section, 0o600)
}

// rcode asks for name over network (udp or tcp) and returns the answer's RCode.
func (h *dnsHost) rcode(network, name string) dnsmessage.RCode {
	h.t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x4448, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		h.t.Fatal(err)
	}
	conn, err := net.Dial(network, h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(watchdog))
	buf := make([]byte, 65535)
	var n int
	if network == "tcp" {
		if _, err = conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(wire)))); err == nil {
			_, err = conn.Write(wire)
		}
		var size [2]byte
		if err == nil {
			_, err = io.ReadFull(conn, size[:])
		}
		if err == nil {
			n, err = io.ReadFull(conn, buf[:binary.BigEndian.Uint16(size[:])])
		}
	} else if _, err = conn.Write(wire); err == nil {
		n, err = conn.Read(buf)
	}
	if err != nil {
		h.t.Fatalf("STUCK/ENVIRONMENT: no %s answer for %s: %v", network, name, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(buf[:n]); err != nil {
		h.t.Fatalf("the %s answer for %s does not read: %v", network, name, err)
	}
	return m.RCode
}

// Scenario (#4448): Given pfB-DNS serving a client the platform's ACL allows, when the platform's acls section comes to refuse that
// client, then pfB-DNS refuses it over UDP and TCP: Core answers by the rows the driver sends, not by a config file of its own.
func TestPfbDNSAnswersByTheRowsOfThePlatformsACL(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	for _, network := range []string{"udp", "tcp"} {
		if got := h.rcode(network, "free.example"); got != dnsmessage.RCodeSuccess {
			t.Fatalf("before: %s free.example = %v, want %v", network, got, dnsmessage.RCodeSuccess)
		}
	}

	writeACLs(t, h.adapter, `{"state":"loaded","rows":[{"netblock":"127.0.0.0/8","action":"allow"},{"netblock":"127.0.0.1/32","action":"refuse"}]}`)
	h.reconfigure()

	for _, network := range []string{"udp", "tcp"} {
		if got := h.rcode(network, "free.example"); got != dnsmessage.RCodeRefused {
			t.Errorf("with 127.0.0.1/32 refused: %s free.example = %v, want %v", network, got, dnsmessage.RCodeRefused)
		}
	}
}

// Scenario (#4448, owner 2026-12-07): Given a platform whose first document cannot give the ACL, pfB-DNS takes nothing over and
// Unbound keeps its port: Core never serves with an ACL it does not know. When a later document gives it, pfB-DNS serves.
func TestPfbDNSServesNothingUntilThePlatformCanGiveTheACL(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := &dnsHost{adapter: dnsAdapter(t, dnsReadReply(t, 1, nil, nil)), dir: dir}
	port := freeport.Get(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)
	writeACLs(t, h.adapter, `{"state":"failed","reason":"the Resolver's access control cannot be read"}`)
	o := &fakeOutpost{t: t, adapter: h.adapter}
	h.runningCore = startCore(t, dir, append(dnsPaths(t, dir), "--settings-backend-cmd", h.adapter.path, "--jobs-fd", o.jobs())...)

	waitFor(t, func() bool {
		return strings.Contains(h.stderr.String(), "pfB-DNS serves nothing until the platform's acls can be read")
	})
	if strings.Contains(h.stderr.String(), "listening udp+tcp") || h.ready() {
		t.Fatalf("pfB-DNS took over without the platform's ACL: ready %t", h.ready())
	}

	writeACLs(t, h.adapter, `{"state":"loaded","rows":[{"netblock":"127.0.0.0/8","action":"allow"}]}`)
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	waitFor(t, h.ready)
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if !h.forwarded("free.example") {
		t.Error("once the ACL was given, free.example is not forwarded")
	}
}

// Scenario (#4448): Core hosts pfB-DNS on its neutral hosting flag, with no Resolver config among its arguments: what it serves,
// and to whom, comes from its settings and the platform document.
func TestCoreHostsPfbDNSOnTheNeutralHostingFlag(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	for _, sub := range []string{"db", "log"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h := &dnsHost{adapter: dnsAdapter(t, dnsReadReply(t, 1, nil, nil)), dir: dir}
	port := freeport.Get(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)
	o := &fakeOutpost{t: t, adapter: h.adapter}
	h.runningCore = startCore(t, dir, "--dns-host", "--db-dir", filepath.Join(dir, "db"), "--log-dir", filepath.Join(dir, "log"),
		"--settings-backend-cmd", h.adapter.path, "--jobs-fd", o.jobs())

	waitFor(t, h.ready)
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if !h.blocked("blocked-a.example") || !h.forwarded("free.example") {
		t.Error("pfB-DNS hosted on --dns-host does not block blocked-a.example and forward free.example")
	}
}

// Scenario (#4448): the upstream check needs the platform's facts, not its ACL: while only the acls section cannot be read, a
// row is still checked.
func TestTheUpstreamCheckDoesNotNeedTheACL(t *testing.T) {
	h := startDNSCoreOff(t, scratchDir(t), nil, map[string]any{"mode": "standalone", "servers": "custom", "customServers": "dot 192.0.2.9"})
	writeACLs(t, h.adapter, `{"state":"failed","reason":"the Resolver's access control cannot be read"}`)

	got := h.post("CheckUpstreamServers", `{"row":{"transport":"normal","host":"","address":"127.0.0.1"}}`)
	if got.status != http.StatusOK {
		t.Errorf("with only the acls section failing, CheckUpstreamServers = %d %s; want the row checked", got.status, got.body)
	}
}
