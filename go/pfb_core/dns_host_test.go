// Core hosts pfB-DNS in its own process (#4303 slice B-c): with the gateway's flags on its command line, Core serves DNS from
// the DNSBL snapshot the Update worker writes to <state>/dnsbl.snapshot, loads it again when an Update is done, and swaps a
// temporary unlock or a settings change in as a new generation without an Update.
package main

import (
	"encoding/binary"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// upstreamA and upstreamAAAA are what the fake Unbound answers every query with: an answer that holds neither came from
// the DNSBL.
var (
	upstreamA    = netip.MustParseAddr("192.0.2.1")
	upstreamAAAA = netip.MustParseAddr("2001:db8::1")
)

// fakeResolver is Unbound's PROXYv2 port over UDP: it strips the header and answers each A and AAAA question.
func fakeResolver(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			hl := 16 + int(binary.BigEndian.Uint16(buf[14:16]))
			var q dnsmessage.Message
			if hl > n || q.Unpack(buf[hl:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired,
				RecursionAvailable: true}, Questions: q.Questions}
			h := dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch q.Questions[0].Type {
			case dnsmessage.TypeA:
				h.Type = dnsmessage.TypeA
				reply.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: upstreamA.As4()}}}
			case dnsmessage.TypeAAAA:
				h.Type = dnsmessage.TypeAAAA
				reply.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AAAAResource{AAAA: upstreamAAAA.As16()}}}
			}
			if wire, err := reply.Pack(); err == nil {
				_, _ = conn.WriteToUDP(wire, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

// projectionDefaults is a projection's values as the settings' defaults give them, with over on top.
func projectionDefaults(t *testing.T, id string, over map[string]any) map[string]any {
	t.Helper()
	for _, p := range settings.Production().Projections {
		if p.ID == id {
			values := map[string]any{}
			for _, f := range p.Fields {
				values[f.Name] = f.Default
			}
			maps.Copy(values, over)
			return values
		}
	}
	t.Fatalf("no projection %s", id)
	return nil
}

// blockingSet is a DNSBL set of one feed that blocks names.
func blockingSet(names ...string) dnsbl.Set {
	return dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "Feed_A", Group: "DNSBL_Test", LogFlag: "1", Mode: "deny",
		Provenance: "feed", Rows: names}}}
}

// writeSnapshot writes the snapshot the Update worker builds from set into path.
func writeSnapshot(t *testing.T, path string, set dnsbl.Set) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := decider.WriteSnapshot(path, set, projectionDefaults(t, "dns", nil), projectionDefaults(t, "policy/dnsbl", nil)); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
}

// dnsHost is a Core that hosts pfB-DNS: its plain DNS address, and the snapshot file it serves.
type dnsHost struct {
	*runningCore
	addr     string
	snapshot string
}

// startDNSCore starts Core in dir with the gateway's flags (plain DNS on a free loopback port, forwarding to a fake Unbound)
// and extra, the snapshot written beforehand by the caller, and waits until the gateway serves.
func startDNSCore(t *testing.T, dir string, extra ...string) *dnsHost {
	t.Helper()
	args := append(gatewayFlags(t, dir), append([]string{"--log-dir", filepath.Join(dir, "log")}, extra...)...)
	c := startCore(t, dir, args...)
	waitFor(t, func() bool { return strings.Contains(c.stderr.String(), "ready upstream ") })
	return &dnsHost{runningCore: c, addr: lastListener(t, c), snapshot: filepath.Join(c.state, "dnsbl.snapshot")}
}

// gatewayFlags is the gateway's part of Core's command line in dir: plain DNS on a free loopback port, forwarding to a fake Unbound.
func gatewayFlags(t *testing.T, dir string) []string {
	t.Helper()
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:\n\taccess-control: 127.0.0.0/8 allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"module", "log"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"--listen", "127.0.0.1", "--port", "0", "--upstream", fakeResolver(t), "--unbound-conf", conf,
		"--tls-pem", filepath.Join(dir, "tls.pem"), "--ctl-socket", filepath.Join(dir, "ctl", "ctl.sock"),
		"--module-dir", filepath.Join(dir, "module"), "--ready-file", filepath.Join(dir, "ready")}
}

// lastListener is the plain DNS address Core logged last.
func lastListener(t *testing.T, c *runningCore) string {
	t.Helper()
	all := regexp.MustCompile(`listening udp\+tcp (127\.0\.0\.1:\d+)`).FindAllStringSubmatch(c.stderr.String(), -1)
	if all == nil {
		t.Fatalf("Core logged no plain DNS listener:\n%s", c.stderr.String())
	}
	return all[len(all)-1][1]
}

// ask sends one query for name of type qtype and returns the addresses the answer holds.
func (h *dnsHost) ask(name string, qtype dnsmessage.Type) []netip.Addr {
	h.t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x4303, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: qtype, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		h.t.Fatal(err)
	}
	conn, err := net.Dial("udp", h.addr)
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(watchdog))
	if _, err := conn.Write(wire); err != nil {
		h.t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		h.t.Fatalf("STUCK/ENVIRONMENT: no answer for %s %v: %v; Core's log:\n%s", name, qtype, err, h.stderr.String())
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil {
		h.t.Fatalf("the answer for %s is not DNS: %v", name, err)
	}
	var out []netip.Addr
	for _, rr := range reply.Answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA))
		}
	}
	return out
}

// forwarded is whether the answer for name came from the fake Unbound: what a name the DNSBL does not block gets.
func (h *dnsHost) forwarded(name string) bool {
	h.t.Helper()
	got := h.ask(name, dnsmessage.TypeA)
	return len(got) == 1 && got[0] == upstreamA
}

// blocked is whether the DNSBL answered name itself: an A answer that is not the fake Unbound's.
func (h *dnsHost) blocked(name string) bool {
	h.t.Helper()
	got := h.ask(name, dnsmessage.TypeA)
	return len(got) > 0 && got[0] != upstreamA
}

// loads counts the snapshot loads Core logged; failures counts the loads it refused, keeping the generation it serves.
func (h *dnsHost) loads() (loaded, refused int) {
	log := h.stderr.String()
	return strings.Count(log, "DNSBL snapshot loaded from "), strings.Count(log, "DNSBL snapshot not loaded, keeping the generation served: ")
}

func TestCoreServesADNSBLBlockAndAForwardFromTheStoredSnapshot(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))

	h := startDNSCore(t, dir)

	if !h.blocked("blocked-a.example") {
		t.Errorf("a name the stored snapshot lists was not answered by the DNSBL: %v; Core's log:\n%s",
			h.ask("blocked-a.example", dnsmessage.TypeA), h.stderr.String())
	}
	if !h.forwarded("free.example") {
		t.Errorf("a name the snapshot does not list was not forwarded: %v, want [%v]", h.ask("free.example", dnsmessage.TypeA), upstreamA)
	}
}

func TestAnUpdateDoneSwapsInTheNewSnapshotAndACorruptOneKeepsTheGenerationServed(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("old.example"))
	h := startDNSCore(t, dir, "--update-cmd", f.path)
	if !h.blocked("old.example") || !h.forwarded("new.example") {
		t.Fatalf("before the Update: old.example blocked %t, new.example forwarded %t; want the stored snapshot served",
			h.blocked("old.example"), h.forwarded("new.example"))
	}

	// Given the Update's worker wrote a new snapshot, when the Update is done, then Core serves it
	writeSnapshot(t, h.snapshot, blockingSet("new.example"))
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	waitFor(t, func() bool { loaded, _ := h.loads(); return loaded >= 2 })
	if !h.blocked("new.example") || !h.forwarded("old.example") {
		t.Errorf("after the Update: new.example blocked %t, old.example forwarded %t; want the new snapshot served", h.blocked("new.example"),
			h.forwarded("old.example"))
	}

	// Given a damaged file, when the next Update is done, then the generation served stays
	if err := os.WriteFile(h.snapshot, []byte("pfbDNSBL damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u2","trigger":"manual"}`), 200, `{}`)
	waitFor(t, func() bool { _, refused := h.loads(); return refused >= 1 })
	if !h.blocked("new.example") || !h.forwarded("old.example") {
		t.Errorf("after a damaged snapshot: new.example blocked %t, old.example forwarded %t; want the last good generation kept",
			h.blocked("new.example"), h.forwarded("old.example"))
	}
}

func TestATemporaryUnlockAndASettingsChangeEachSwapAGenerationWithoutAnUpdate(t *testing.T) {
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	store := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(store), set); err != nil { // the Update's publication, which holds the unlocks
		t.Fatal(err)
	}
	adapter := newFakeAdapter(t, readReply(t, 1, nil))
	h := startDNSCore(t, dir, "--resource-dir", store, "--settings-backend-cmd", adapter.path)

	// Scenario: an unlock lifts the block at once, a Lock restores it
	if !h.blocked("locked.example") {
		t.Fatalf("before the unlock locked.example is not blocked: %v", h.ask("locked.example", dnsmessage.TypeA))
	}
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL"}]}`), 200, `{}`)
	if !h.forwarded("locked.example") {
		t.Errorf("after the unlock locked.example is not forwarded: %v", h.ask("locked.example", dnsmessage.TypeA))
	}
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un2","unlocks":[]}`), 200, `{}`)
	if !h.blocked("locked.example") {
		t.Errorf("after the Lock locked.example is not blocked again: %v", h.ask("locked.example", dnsmessage.TypeA))
	}

	// Scenario: a saved noAAAA list applies at the settings notice
	if got := h.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 1 || got[0] != upstreamAAAA {
		t.Fatalf("before the settings change the AAAA of v6.example = %v, want the forwarded [%v]", got, upstreamAAAA)
	}
	adapter.reply(readReply(t, 2, map[string]any{"noAaaa": true, "noAaaaList": []any{map[string]any{"domain": "v6.example"}}}))
	if got := h.post("SettingsChanged", `{}`); got.status != 200 {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	if got := h.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 0 {
		t.Errorf("after the settings change the AAAA of v6.example = %v, want none (noAAAA)", got)
	}
	if loaded, _ := h.loads(); loaded != 1 {
		t.Errorf("Core loaded the snapshot %d times, want once (at start): the unlock and the settings swap without a load", loaded)
	}
}

// issue #4303: an Update's apply that changes pfB-DNS's flags restarts the gateway alone, inside Core: a Core restart would end the
// Update it runs (its API gone under the caller following it, its snapshot reload lost).
func TestRestartDNSServesTheNewFlagsInCoresOwnProcessAndNoFlagsStopTheGateway(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir)
	before := h.addr
	flags, err := json.Marshal(map[string]any{"requestId": "r1", "args": gatewayFlags(t, dir)})
	if err != nil {
		t.Fatal(err)
	}

	// When the gateway is restarted with new flags (a new free port), then the same Core serves them, from its snapshot
	wantJSON(t, h.post("RestartDNS", string(flags)), 200, `{}`)
	h.addr = lastListener(t, h.runningCore)
	if h.addr == before {
		t.Fatalf("the restarted gateway logged no new listener; Core's log:\n%s", h.stderr.String())
	}
	if !h.blocked("blocked-a.example") || !h.forwarded("free.example") {
		t.Errorf("after the restart: blocked-a.example blocked %t, free.example forwarded %t; want the snapshot served",
			h.blocked("blocked-a.example"), h.forwarded("free.example"))
	}
	if old, err := net.ListenPacket("udp", before); err != nil {
		t.Errorf("the old listener %s is still bound after the restart: %v", before, err)
	} else {
		_ = old.Close()
	}

	// When it is restarted with no flags, then it stops, and Core still answers
	wantJSON(t, h.post("RestartDNS", `{"requestId":"r2","args":[]}`), 200, `{}`)
	if _, err := os.Stat(filepath.Join(dir, "ready")); !os.IsNotExist(err) {
		t.Errorf("the stopped gateway left its ready file: %v", err)
	}
	if got := h.post("RestartDNS", `{"requestId":"r3","args":["--no-such-flag"]}`); got.status != 400 {
		t.Errorf("RestartDNS with a flag the gateway does not know = %d %s, want 400", got.status, got.body)
	}
}

func TestRestartDNSStartsTheGatewayInACoreStartedWithoutIt(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	c := startCore(t, dir, "--log-dir", filepath.Join(dir, "log"))
	flags, err := json.Marshal(map[string]any{"requestId": "r1", "args": gatewayFlags(t, dir)})
	if err != nil {
		t.Fatal(err)
	}

	wantJSON(t, c.post("RestartDNS", string(flags)), 200, `{}`)

	h := &dnsHost{runningCore: c, addr: lastListener(t, c)}
	if !h.blocked("blocked-a.example") || !h.forwarded("free.example") {
		t.Errorf("blocked-a.example blocked %t, free.example forwarded %t; want the snapshot served by the gateway started in Core",
			h.blocked("blocked-a.example"), h.forwarded("free.example"))
	}
}

// issue #4303: Core reads its settings again before each Update, whatever changed config.xml (a page that tells it, a restore, an HA
// sync, a script): pfB-DNS serves them once that Update is done, as pfb-dns did from the ini each Update wrote, not only on a
// SettingsChanged. The VM case: IDN Blocking set to Confusable, then an Update, left the homoglyph answered upstream.
func TestAnUpdateServesTheSettingsCoreReadForItWithoutASettingsChanged(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	adapter := newFakeAdapter(t, readReply(t, 1, nil))
	h := startDNSCore(t, dir, "--update-cmd", f.path, "--settings-backend-cmd", adapter.path)
	const homoglyph = "xn--pple-43d.com" // аpple: Cyrillic U+0430 among Latin, a confusable the IDN analyzer blocks
	if !h.forwarded(homoglyph) {
		t.Fatalf("with IDN Blocking off the homoglyph is not forwarded: %v", h.ask(homoglyph, dnsmessage.TypeA))
	}

	// Given IDN Blocking set to Confusable in the settings backend, told to nobody, when an Update runs and is done
	adapter.reply(readReply(t, 2, map[string]any{"idnMode": "confusable"}))
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	waitFor(t, func() bool { loaded, _ := h.loads(); return loaded >= 2 })

	// Then pfB-DNS serves it: the homoglyph is blocked
	if !h.blocked(homoglyph) {
		t.Errorf("after the Update the homoglyph is not blocked: %v; Core's log:\n%s", h.ask(homoglyph, dnsmessage.TypeA), h.stderr.String())
	}
}

// issue #4303: Core is the truth of what pfB-DNS serves. GetDNS answers whether its gateway serves and with which flags,
// whether Core was started with them or restarted the gateway in-process; a gateway that does not serve has none.
func TestGetDNSSaysWhetherTheGatewayServesAndWithWhichFlags(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	flags := gatewayFlags(t, dir)
	c := startCore(t, dir, append(append([]string{"--update-loop=false"}, flags...), "--log-dir", filepath.Join(dir, "log"))...)
	waitFor(t, func() bool { return strings.Contains(c.stderr.String(), "ready upstream ") })
	want, err := json.Marshal(map[string]any{"serving": true, "args": flags})
	if err != nil {
		t.Fatal(err)
	}
	wantJSON(t, c.post("GetDNS", `{}`), 200, string(want))

	// Stopped in-process: serving nothing
	wantJSON(t, c.post("RestartDNS", `{"requestId":"r1","args":[]}`), 200, `{}`)
	wantJSON(t, c.post("GetDNS", `{}`), 200, `{"serving":false,"args":[]}`)

	// Restarted in-process onto flags whose listener cannot be bound: not serving, though asked to
	held, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	port := held.LocalAddr().(*net.UDPAddr).Port
	if heldTCP, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
		defer heldTCP.Close()
	}
	bad := gatewayFlags(t, dir)
	for i, a := range bad {
		if a == "--port" {
			bad[i+1] = strconv.Itoa(port)
		}
	}
	body, _ := json.Marshal(map[string]any{"requestId": "r2", "args": bad})
	wantJSON(t, c.post("RestartDNS", string(body)), 200, `{}`)
	wantJSON(t, c.post("GetDNS", `{}`), 200, `{"serving":false,"args":[]}`)

	// Restarted in-process onto good flags: serving them
	good := gatewayFlags(t, dir)
	body, _ = json.Marshal(map[string]any{"requestId": "r3", "args": good})
	wantJSON(t, c.post("RestartDNS", string(body)), 200, `{}`)
	want, _ = json.Marshal(map[string]any{"serving": true, "args": good})
	wantJSON(t, c.post("GetDNS", `{}`), 200, string(want))
}
