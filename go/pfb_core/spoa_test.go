package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// listsOn is settings that have SPOA answer from every deny list.
func listsOn(t *testing.T) *settings.Store {
	t.Helper()
	st, err := settings.Load(&csBackend{values: map[string]map[string]any{"spoa": {"enabled": true}}}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func actionVars(actions []spoa.Action) map[string]spoa.Value {
	out := make(map[string]spoa.Value, len(actions))
	for _, a := range actions {
		out[a.Name] = a.Value
	}
	return out
}

func TestSPOAEngineLoadLookupHotSwapAndAliasOverride(t *testing.T) {
	dbDir := t.TempDir()
	denyDir := filepath.Join(dbDir, "deny")
	if err := os.MkdirAll(denyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(denyDir, "FireHOL_L1_v4.txt"), []byte("# comment\n198.51.100.0/24\n203.0.113.42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(denyDir, "Spamhaus_v6.txt"), []byte("2001:db8:bad::/48\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := newSPOAEngine(context.Background(), dbDir, listsOn(t), nil)
	snap := eng.Reload()
	if snap.generation != 1 || snap.entriesV4 != 2 || snap.entriesV6 != 1 {
		t.Fatalf("initial Reload = gen %d v4=%d v6=%d, want gen 1 v4=2 v6=1", snap.generation, snap.entriesV4, snap.entriesV6)
	}

	// 1. Global lookup hits IPv4 CIDR with alias/feed/action attribution.
	acts, blocked, err := eng.Handle(context.Background(), []spoa.Message{{
		Name: "pfb-check",
		Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("198.51.100.77"))}},
	}})
	if err != nil || !blocked {
		t.Fatalf("Handle v4 = (blocked=%v, err=%v), want blocked=true", blocked, err)
	}
	v := actionVars(acts)
	if !v["blocked"].Bool || v["alias"].String != "pfB_FireHOL_L1_v4" || v["feed"].String != "FireHOL_L1_v4" || v["action"].String != "deny" {
		t.Fatalf("unexpected v4 vars: %+v", v)
	}

	// 2. Global lookup hits IPv6 prefix.
	acts, blocked, _ = eng.Handle(context.Background(), []spoa.Message{{
		Name: "pfb-check",
		Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("2001:db8:bad::99"))}},
	}})
	if !blocked || actionVars(acts)["alias"].String != "pfB_Spamhaus_v6" {
		t.Fatalf("Handle v6 = (blocked=%v, acts=%+v)", blocked, acts)
	}

	// 3. Per-message alias override narrows lookup to only that alias.
	acts, blocked, _ = eng.Handle(context.Background(), []spoa.Message{{
		Name: "pfb-check",
		Args: []spoa.KV{
			{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("198.51.100.77"))},
			{Key: "alias", Value: spoa.StringValue("pfB_Spamhaus_v6")},
		},
	}})
	if blocked || actionVars(acts)["blocked"].Bool {
		t.Fatalf("alias override should not match FireHOL IP: blocked=%v acts=%+v", blocked, acts)
	}

	// 4. Clean IP returns blocked=false.
	acts, blocked, _ = eng.Handle(context.Background(), []spoa.Message{{
		Name: "pfb-check",
		Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("192.0.2.1"))}},
	}})
	if blocked || actionVars(acts)["blocked"].Bool {
		t.Fatalf("clean IP matched: blocked=%v acts=%+v", blocked, acts)
	}

	// 5. Hot-swap: update file on disk and call ReloadSPOA API method; new IP immediately blocked, old IP cleared.
	if err := os.WriteFile(filepath.Join(denyDir, "FireHOL_L1_v4.txt"), []byte("192.0.2.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	methods := spoaMethods(eng)
	res, err := methods["ReloadSPOA"].call(context.Background(), []byte(`{"requestId":"req-1"}`))
	if err != nil {
		t.Fatalf("ReloadSPOA: %v", err)
	}
	st := res.(spoaStatusResp)
	if !st.Enabled || st.Generation != 2 || st.EntriesV4 != 1 {
		t.Fatalf("ReloadSPOA status = %+v", st)
	}
	_, blockedOld, _ := eng.Handle(context.Background(), []spoa.Message{{
		Name: "pfb-check",
		Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("198.51.100.77"))}},
	}})
	_, blockedNew, _ := eng.Handle(context.Background(), []spoa.Message{{
		Name: "pfb-check",
		Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr("192.0.2.55"))}},
	}})
	if blockedOld || !blockedNew {
		t.Fatalf("after hot-swap: blockedOld=%v (want false), blockedNew=%v (want true)", blockedOld, blockedNew)
	}

	// 6. GetSPOAStatus reports per-alias and per-feed hit counters.
	stRes, err := methods["GetSPOAStatus"].call(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatalf("GetSPOAStatus: %v", err)
	}
	finalSt := stRes.(spoaStatusResp)
	if finalSt.ByAlias["pfB_FireHOL_L1_v4"] != 2 || finalSt.ByFeed["FireHOL_L1_v4"] != 2 {
		t.Fatalf("hit counters = %+v, want 2 for FireHOL_L1_v4", finalSt)
	}
}

// One listener answers both checks (#4303 slice D): each enabled check sets its own variables, a disabled one sets none, and
// CrowdSec's AppSec step is skipped once pfBlockerNG's lists blocked the request.
func TestOneSPOAHandlerAnswersForEachEnabledCheck(t *testing.T) {
	dbDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dbDir, "deny"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "deny", "FireHOL_L1_v4.txt"), []byte("198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var appSecAsked []bool
	crowdSec := func(_ context.Context, ip netip.Addr, _ spoa.Message, listsBan, _ bool) ([]spoa.Action, bool) {
		appSecAsked = append(appSecAsked, !listsBan)
		if ip == netip.MustParseAddr("203.0.113.9") || ip == netip.MustParseAddr("198.51.100.7") {
			return []spoa.Action{spoa.SetTxnVar("crowdsec.remediation", spoa.StringValue("ban"))}, true
		}
		return []spoa.Action{spoa.SetTxnVar("crowdsec.remediation", spoa.StringValue("bypass"))}, false
	}
	ask := func(eng *spoaEngine, ip string) (map[string]spoa.Value, bool) {
		t.Helper()
		acts, blocked, err := eng.Handle(context.Background(), []spoa.Message{{
			Name: "pfb-check",
			Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr(ip))}},
		}})
		if err != nil {
			t.Fatalf("Handle(%s): %v", ip, err)
		}
		return actionVars(acts), blocked
	}

	both := newSPOAEngine(context.Background(), dbDir, listsOn(t), nil)
	both.Reload()
	both.crowdSec = crowdSec

	// Scenario: both checks on, the address in both trees: each sets its variables, and AppSec is not asked for.
	v, blocked := ask(both, "198.51.100.7")
	if !blocked || !v["blocked"].Bool || v["alias"].String != "pfB_FireHOL_L1_v4" || v["crowdsec.remediation"].String != "ban" {
		t.Fatalf("hit in both: blocked=%v vars=%+v; want pfB's and CrowdSec's variables set", blocked, v)
	}
	if len(appSecAsked) != 1 || appSecAsked[0] {
		t.Fatalf("AppSec asked = %v; want [false] once pfB blocked", appSecAsked)
	}

	// Scenario: both on, a CrowdSec hit alone: pfB answers not blocked, AppSec may run, and the request is blocked.
	v, blocked = ask(both, "203.0.113.9")
	if !blocked || v["blocked"].Bool || v["crowdsec.remediation"].String != "ban" {
		t.Fatalf("CrowdSec hit: blocked=%v vars=%+v; want blocked by CrowdSec only", blocked, v)
	}
	if len(appSecAsked) != 2 || !appSecAsked[1] {
		t.Fatalf("AppSec asked = %v; want true when pfB did not block", appSecAsked)
	}

	// Scenario: pfB's lists off: its tree is not looked at and none of its variables are set.
	csOnly := newSPOAEngine(context.Background(), dbDir, nil, nil)
	csOnly.Reload()
	csOnly.crowdSec = crowdSec
	v, blocked = ask(csOnly, "198.51.100.7")
	if _, set := v["blocked"]; set || !blocked || v["crowdsec.remediation"].String != "ban" {
		t.Fatalf("lists off: blocked=%v vars=%+v; want CrowdSec's variables alone", blocked, v)
	}

	// Scenario: CrowdSec off: only pfB's variables.
	listsOnly := newSPOAEngine(context.Background(), dbDir, listsOn(t), nil)
	listsOnly.Reload()
	v, blocked = ask(listsOnly, "198.51.100.7")
	if _, set := v["crowdsec.remediation"]; set || !blocked || !v["blocked"].Bool {
		t.Fatalf("CrowdSec off: blocked=%v vars=%+v; want pfB's variables alone", blocked, v)
	}
}

// Without pfBlockerNG's lists the listener still runs for CrowdSec: its status names it, and says the lists are off.
func TestSPOAStatusReportsTheListenerWithoutTheLists(t *testing.T) {
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ln.(*net.TCPListener).File()
	_ = ln.Close()
	addr := ln.Addr().String()
	eng.use(addr, f, "")
	defer eng.use("", nil, "")
	if st := eng.status(); st.Enabled || st.Listen != addr {
		t.Fatalf("status = %+v; want the listener named and the lists off", st)
	}
	res, err := spoaMethods(eng)["ReloadSPOA"].call(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if st := res.(spoaStatusResp); st.Enabled || st.Listen != addr || st.Generation != 0 {
		t.Fatalf("ReloadSPOA = %+v; want the listener named, the lists off and nothing loaded", st)
	}
}

// Each refresh hands Core the Outpost's socket again: the same address keeps the server it has, and HAProxy its connections.
func TestTheSameSPOAAddressAgainKeepsHAProxysConnections(t *testing.T) {
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := ln.(*net.TCPListener).File()
	again, _ := ln.(*net.TCPListener).File()
	_ = ln.Close()
	addr := ln.Addr().String()
	eng.use(addr, first, "")
	defer eng.close()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hello, _ := spoa.EncodeKVList([]spoa.KV{
		{Key: "supported-versions", Value: spoa.StringValue("2.0")},
		{Key: "max-frame-size", Value: spoa.Uint32Value(16384)},
		{Key: "capabilities", Value: spoa.StringValue("pipelining")},
	})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeHaproxyHello, Flags: spoa.FrameFlagFin, Payload: hello}); err != nil {
		t.Fatal(err)
	}
	if f, err := spoa.ReadFrame(c, 16384); err != nil || f.Type != spoa.FrameTypeAgentHello {
		t.Fatalf("hello = %+v, %v; want the agent's hello", f, err)
	}

	eng.use(addr, again, "")

	// the connection still serves: a check on it is answered (a server that was replaced would have closed it)
	check := spoa.EncodeString(nil, "pfb-check")
	check = append(check, 1)
	check = spoa.EncodeString(check, "src-ip")
	check, _ = spoa.EncodeValue(check, spoa.IPValue(netip.MustParseAddr("192.0.2.1")))
	if err := spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeNotify, Flags: spoa.FrameFlagFin, StreamID: 1, FrameID: 1, Payload: check}); err != nil {
		t.Fatalf("HAProxy's connection after the same address came again: %v, want it open", err)
	}
	if f, err := spoa.ReadFrame(c, 16384); err != nil || f.Type != spoa.FrameTypeAck || f.StreamID != 1 {
		t.Errorf("HAProxy's check after the same address came again = %+v, %v; want its ACK on the same connection", f, err)
	}
}

// Scenario (#4804): the Outpost cannot bind the address Core serves, as Core itself holds it (the address went to another and back,
// and the Outpost's answer in between came too late). Core keeps its listener. An address another program holds is reported once
// and leaves no listener: the old address is no longer the one set.
func TestARefusalOfTheSPOAAddressCoreServesKeepsItsListener(t *testing.T) {
	var logged []string
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, func(format string, a ...any) {
		if line := fmt.Sprintf(format, a...); strings.HasPrefix(line, "cannot listen") {
			logged = append(logged, line)
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ln.(*net.TCPListener).File()
	_ = ln.Close()
	addr := ln.Addr().String()
	eng.use(addr, f, "")
	defer eng.close()
	_, err = net.Listen("tcp", addr)
	if err == nil {
		t.Fatalf("a second bind of %s succeeded while Core serves it", addr)
	}

	eng.use(addr, nil, err.Error())

	if got := eng.status().Listen; got != addr || !spoaAnswers(addr) {
		t.Fatalf("after the refusal of %s the status names %q, want Core's listener still named and answering", addr, got)
	}
	if len(logged) != 0 {
		t.Errorf("logged %q while Core serves the address, want no refusal", logged)
	}

	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	taken := other.Addr().String()
	eng.use(taken, nil, "address already in use")
	eng.use(taken, nil, "address already in use")
	if got := eng.status().Listen; got != "" || spoaAnswers(addr) {
		t.Errorf("with %s held by another program the status names %q, want no listener", taken, got)
	}
	if want := []string{"cannot listen for SPOA on " + taken + ": address already in use"}; !slices.Equal(logged, want) {
		t.Errorf("logged %q, want %q", logged, want)
	}
}

// WHEN an Update ends or ReloadSPOA is asked while the lists are off THEN nothing is rebuilt: the generation stays where it
// was, and GetSPOAStatus never shows a reload of lists nothing answers from.
func TestSPOARefreshLeavesTheListsAloneWhileTheyAreOff(t *testing.T) {
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, nil)
	if s := eng.Reload(); s != nil || eng.status().Generation != 0 {
		t.Fatalf("refresh with the lists off = %+v, generation %d; want nothing rebuilt", s, eng.status().Generation)
	}
	// Lists the settings turned off since the last build are rebuilt, empty
	b := &csBackend{values: map[string]map[string]any{"spoa": {"enabled": true}}}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	eng = newSPOAEngine(context.Background(), t.TempDir(), st, nil)
	if s := eng.Reload(); s == nil || !s.lists {
		t.Fatalf("refresh with the lists on = %+v; want them built", s)
	}
	b.mu.Lock()
	b.values["spoa"] = map[string]any{"enabled": false}
	b.mu.Unlock()
	if _, err := st.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return !eng.status().Enabled }) // the settings read turned them off, no Update needed
}
