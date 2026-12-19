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
	"sync/atomic"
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

// fakeResolver is Unbound's PROXYv2 port over UDP: it strips the header and answers each A and AAAA question, a name under
// fail.example with a SERVFAIL, and one under slow.example too at first: from its second question of a type on it answers after 700 ms.
func fakeResolver(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf, asked := make([]byte, 65535), map[dnsmessage.Question]bool{}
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
			failing := strings.HasSuffix(q.Questions[0].Name.String(), ".fail.example.")
			delay := time.Duration(0)
			if question := q.Questions[0]; strings.HasSuffix(question.Name.String(), ".slow.example.") {
				failing, delay, asked[question] = !asked[question], 700*time.Millisecond, true
			}
			switch q.Questions[0].Type {
			case dnsmessage.TypeA:
				h.Type = dnsmessage.TypeA
				reply.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: upstreamA.As4()}}}
			case dnsmessage.TypeAAAA:
				h.Type = dnsmessage.TypeAAAA
				reply.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AAAAResource{AAAA: upstreamAAAA.As16()}}}
			}
			if failing {
				reply.RCode, reply.Answers = dnsmessage.RCodeServerFailure, nil
			}
			if wire, err := reply.Pack(); err == nil {
				time.AfterFunc(delay, func() { _, _ = conn.WriteToUDP(wire, from) })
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

// dnsHost is a Core that hosts pfB-DNS: its plain DNS address, the snapshot file it serves, and its settings adapter.
type dnsHost struct {
	*runningCore
	addr     string
	snapshot string
	adapter  *fakeAdapter
	outpost  *fakeOutpost
	dir      string
	seq      atomic.Int64 // numbers the requestIds of control calls
}

// dnsAdapter is a settings adapter that also answers the DNS platform driver's ops: dns with the facts file, dns_notice recorded
// (notices).
func dnsAdapter(t *testing.T, reply string) *fakeAdapter {
	t.Helper()
	f := newFakeAdapter(t, reply)
	// Core calls the adapter concurrently (a settings read beside pfB-DNS's platform data): each call matches its own request
	f.script(`req="$(cat)"; printf '%s\n' "$req" > "$D/req"; echo run >> "$D/runs"
case "$req" in
*'"op":"dns"'*) printf '{"version":1,"dns":%s}' "$(cat "$D/facts")" ;;
*'"op":"dns_notice"'*) printf '%s\n' "$req" >> "$D/notices"; echo '{"version":1}' ;;
*) case "$req" in *'"op":"write"'*) printf '%s\n' "$req" > "$D/wreq" ;; esac; cat "$D/reply" ;;
esac`)
	return f
}

// writeFacts writes the DNS platform data the adapter answers: loopback up, the Resolver enabled, plain DNS on port, Unbound's backend
// at upstream, and over on top (top-level keys).
func writeFacts(t *testing.T, adapter *fakeAdapter, port int, upstream string, over map[string]any) {
	t.Helper()
	_, backend, _ := net.SplitHostPort(upstream)
	facts := map[string]any{
		"interfaces": map[string]any{"lo0": map[string]any{"state": "up", "addresses": []string{"127.0.0.1"}}},
		"resolver":   map[string]any{"enabled": true, "port": strconv.Itoa(port), "backendPort": backend, "loopback": "127.0.0.1"},
	}
	maps.Copy(facts, over)
	b, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, filepath.Join(adapter.dir, "facts"), string(b), 0o600)
}

// dnsReadReply is the adapter's read: pfBlockerNG, pfB-DNS and DNSBL on, pfB-DNS on loopback in Unbound mode, dns over on the dns
// projection and pfbdns over on the pfbdns one.
func dnsReadReply(t *testing.T, revision uint64, dns, pfbdns map[string]any) string {
	t.Helper()
	values := map[string]map[string]any{"dns": projectionDefaults(t, "dns", map[string]any{"pfbDnsEnabled": true}),
		"maintenance":  projectionDefaults(t, "maintenance", map[string]any{"enabled": true}),
		"policy/dnsbl": projectionDefaults(t, "policy/dnsbl", map[string]any{"enabled": true}),
		"pfbdns":       projectionDefaults(t, "pfbdns", map[string]any{"interfaces": "lo0"})}
	maps.Copy(values["dns"], dns)
	maps.Copy(values["pfbdns"], pfbdns)
	b, err := json.Marshal(map[string]any{"version": 1, "revision": revision, "settings": values})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// dnsPaths is Core hosting pfB-DNS, with its files in dir.
func dnsPaths(t *testing.T, dir string) []string {
	t.Helper()
	for _, sub := range []string{"db", "log"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"--dns-host", "--db-dir", filepath.Join(dir, "db"), "--log-dir", filepath.Join(dir, "log")}
}

// dnsPorts counts the ports freeDNSPort tried.
var dnsPorts atomic.Int32

// freeDNSPort is a loopback port free for UDP and TCP, and no other test's until t ends (#4408): it is below the ports Linux
// gives out by default (from 32768), so that no other socket gets it before the test binds it, and an abstract Unix socket keeps the other
// test processes off it.
func freeDNSPort(t *testing.T) int {
	t.Helper()
	const first, ports = 20000, 10000
	for range ports {
		port := first + int(dnsPorts.Add(1))%ports
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		held, err := net.Listen("unix", "@pfb-core-test-port-"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		u, err := net.ListenPacket("udp4", address)
		if err == nil {
			_ = u.Close()
			var l net.Listener
			if l, err = net.Listen("tcp4", address); err == nil {
				_ = l.Close()
				t.Cleanup(func() { _ = held.Close() })
				return port
			}
		}
		_ = held.Close()
	}
	t.Fatal("no free port")
	return 0
}

// startDNSCore starts Core in dir with pfB-DNS's files, its settings (dns over the defaults) and platform data from a fake adapter
// (plain DNS on a free loopback port that a fake Outpost binds, forwarding to a fake Unbound), the snapshot written beforehand by the caller, and waits
// until the gateway serves.
func startDNSCore(t *testing.T, dir string, dns map[string]any, extra ...string) *dnsHost {
	t.Helper()
	h := startDNSCoreOff(t, dir, dns, nil, extra...)
	waitFor(t, h.ready) // not the log's "ready upstream", which comes before the status says so (#4525)
	h.addr = lastListener(t, h.runningCore)
	return h
}

// startDNSCoreOff starts Core as startDNSCore does, with pfbdns over the pfbdns settings, without waiting for pfB-DNS.
func startDNSCoreOff(t *testing.T, dir string, dns, pfbdns map[string]any, extra ...string) *dnsHost {
	t.Helper()
	return startDNSCoreOn(t, dir, dnsPaths(t, dir), dns, pfbdns, extra...)
}

// startDNSCoreOn is startDNSCoreOff with paths in place of dnsPaths.
func startDNSCoreOn(t *testing.T, dir string, paths []string, dns, pfbdns map[string]any, extra ...string) *dnsHost {
	t.Helper()
	h := &dnsHost{adapter: dnsAdapter(t, dnsReadReply(t, 1, dns, pfbdns)), dir: dir}
	writeFacts(t, h.adapter, freeDNSPort(t), fakeResolver(t), nil)
	o := &fakeOutpost{t: t, adapter: h.adapter} // binds pfB-DNS's sockets, as the Outpost does
	h.outpost = o
	args := append(paths, append([]string{"--settings-backend-cmd", h.adapter.path, "--jobs-fd", o.jobs()}, extra...)...)
	h.runningCore = startCore(t, dir, args...)
	h.snapshot = filepath.Join(h.state, "dnsbl.snapshot")
	return h
}

// lastListener is the plain DNS address Core logged last.
func lastListener(t *testing.T, c *runningCore) string {
	t.Helper()
	all := regexp.MustCompile(`listening udp\+tcp (127\.0\.0\.1:\d+)`).FindAllStringSubmatch(c.stderr.String(), -1)
	if all == nil {
		t.Fatal("Core logged no plain DNS listener")
	}
	return all[len(all)-1][1]
}

// ask sends one query for name of type qtype and returns the addresses the answer holds.
func (h *dnsHost) ask(name string, qtype dnsmessage.Type) []netip.Addr {
	h.t.Helper()
	_, addrs := h.askRCode(name, qtype)
	return addrs
}

// askRCode is ask with the answer's rcode.
func (h *dnsHost) askRCode(name string, qtype dnsmessage.Type) (dnsmessage.RCode, []netip.Addr) {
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
	return reply.RCode, out
}

// forwarded is whether the answer for name came from the fake Unbound: what a name the DNSBL does not block gets.
func (h *dnsHost) forwarded(name string) bool {
	h.t.Helper()
	got := h.ask(name, dnsmessage.TypeA)
	return len(got) == 1 && got[0] == upstreamA
}

// blocked is whether the DNSBL answered name itself: an A answer that is not the fake Unbound's. An answer without an address is
// neither and fails the test: a SERVFAIL must not pass for "not blocked".
func (h *dnsHost) blocked(name string) bool {
	h.t.Helper()
	got := h.ask(name, dnsmessage.TypeA)
	if len(got) == 0 {
		h.t.Errorf("the answer for %s has no address: neither blocked nor forwarded", name)
		return false
	}
	return got[0] != upstreamA
}

// loads counts the snapshot loads Core logged; failures counts the loads it refused, keeping the generation it serves.
func (h *dnsHost) loads() (loaded, refused int) {
	log := h.stderr.String()
	return strings.Count(log, "DNSBL snapshot loaded from "), strings.Count(log, "DNSBL snapshot not loaded, keeping the generation served: ")
}

func TestCoreServesADNSBLBlockAndAForwardFromTheStoredSnapshot(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))

	h := startDNSCore(t, dir, nil)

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
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path)
	if !h.blocked("old.example") || !h.forwarded("new.example") {
		t.Fatalf("before the Update: old.example blocked %t, new.example forwarded %t; want the stored snapshot served",
			h.blocked("old.example"), h.forwarded("new.example"))
	}

	// Given the Update's worker wrote a new snapshot, when the Update is done, then Core serves it
	writeSnapshot(t, h.snapshot, blockingSet("new.example"))
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	// the load is logged before its generation is swapped in: the swap is what is waited for
	waitFor(t, func() bool { return h.blocked("new.example") })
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
	h := startDNSCore(t, dir, nil, "--resource-dir", store)

	// Scenario: an unlock lifts the block at once, a Lock restores it
	if !h.blocked("locked.example") {
		t.Fatalf("before the unlock locked.example is not blocked: %v", h.ask("locked.example", dnsmessage.TypeA))
	}
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL","expires":`+soon+`}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.forwarded("locked.example") }) // the reply does not wait for the gateway
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un2","unlocks":[]}`), 200, `{}`)
	waitFor(t, func() bool { return h.blocked("locked.example") })

	// Scenario: a saved noAAAA list applies at the settings notice
	if got := h.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 1 || got[0] != upstreamAAAA {
		t.Fatalf("before the settings change the AAAA of v6.example = %v, want the forwarded [%v]", got, upstreamAAAA)
	}
	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"noAaaa": true, "noAaaaList": []any{map[string]any{"domain": "v6.example"}}}, nil))
	if got := h.post("SettingsChanged", `{}`); got.status != 200 {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	waitFor(t, func() bool { return len(h.ask("v6.example", dnsmessage.TypeAAAA)) == 0 }) // noAAAA
	if loaded, _ := h.loads(); loaded != 1 {
		t.Errorf("Core loaded the snapshot %d times, want once (at start): the unlock and the settings swap without a load", loaded)
	}
}

// issue #4303: Core reads its settings again before each Update, whatever changed config.xml (a page that tells it, a restore, an HA
// sync, a script): pfB-DNS serves them once that Update is done, as pfb-dns did from the ini each Update wrote, not only on a
// SettingsChanged. noAAAA stands for them: pfB-DNS takes it from the settings, not from the snapshot, which the fake Update does
// not write.
func TestAnUpdateServesTheSettingsCoreReadForItWithoutASettingsChanged(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path)
	if got := h.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 1 || got[0] != upstreamAAAA {
		t.Fatalf("with noAAAA off the AAAA of v6.example = %v, want the forwarded [%v]", got, upstreamAAAA)
	}

	// Given a noAAAA list in the settings backend, told to nobody, when an Update runs and is done
	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"noAaaa": true, "noAaaaList": []any{map[string]any{"domain": "v6.example"}}}, nil))
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")

	// Then pfB-DNS serves it: the name has no AAAA, and that is no failure
	waitFor(t, func() bool {
		rcode, addrs := h.askRCode("v6.example", dnsmessage.TypeAAAA)
		return rcode == dnsmessage.RCodeSuccess && len(addrs) == 0
	})
}
