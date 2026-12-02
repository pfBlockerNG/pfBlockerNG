package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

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

	eng := newSPOAEngine("127.0.0.1:10090", dbDir, nil, "", true, nil)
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
	crowdSec := func(_ context.Context, ip netip.Addr, _ spoa.Message, appSec bool) ([]spoa.Action, bool) {
		appSecAsked = append(appSecAsked, appSec)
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

	both := newSPOAEngine("127.0.0.1:10090", dbDir, nil, "", true, nil)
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
	csOnly := newSPOAEngine("127.0.0.1:10090", dbDir, nil, "", false, nil)
	csOnly.Reload()
	csOnly.crowdSec = crowdSec
	v, blocked = ask(csOnly, "198.51.100.7")
	if _, set := v["blocked"]; set || !blocked || v["crowdsec.remediation"].String != "ban" {
		t.Fatalf("lists off: blocked=%v vars=%+v; want CrowdSec's variables alone", blocked, v)
	}

	// Scenario: CrowdSec off: only pfB's variables.
	listsOnly := newSPOAEngine("127.0.0.1:10090", dbDir, nil, "", true, nil)
	listsOnly.Reload()
	v, blocked = ask(listsOnly, "198.51.100.7")
	if _, set := v["crowdsec.remediation"]; set || !blocked || !v["blocked"].Bool {
		t.Fatalf("CrowdSec off: blocked=%v vars=%+v; want pfB's variables alone", blocked, v)
	}
}

// Without pfBlockerNG's lists the listener still runs for CrowdSec: its status names it, and says the lists are off.
func TestSPOAStatusReportsTheListenerWithoutTheLists(t *testing.T) {
	eng := newSPOAEngine("127.0.0.1:10090", t.TempDir(), nil, "", false, nil)
	if st := eng.status(); st.Enabled || st.Listen != "127.0.0.1:10090" {
		t.Fatalf("status = %+v; want the listener named and the lists off", st)
	}
	res, err := spoaMethods(eng)["ReloadSPOA"].call(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if st := res.(spoaStatusResp); st.Enabled || st.Listen != "127.0.0.1:10090" || st.Generation != 0 {
		t.Fatalf("ReloadSPOA = %+v; want the listener named, the lists off and nothing loaded", st)
	}
}

// A SPOA listener that cannot bind (its address taken) costs HAProxy its checks, never Core: DNS and the API keep serving.
func TestASPOAListenerThatCannotBindLeavesCoreServing(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	c := startCore(t, scratchDir(t), "--spoa-listen", taken.Addr().String())
	if !strings.Contains(c.stderr.String(), "cannot listen for SPOA on "+taken.Addr().String()) {
		t.Fatalf("Core served without saying the SPOA listener failed; its log:\n%s", c.stderr.String())
	}
	if st := c.post("GetSPOAStatus", `{}`); st.status != http.StatusOK {
		t.Fatalf("GetSPOAStatus = %d %s; want Core answering", st.status, st.body)
	}
}

// The listener that could not bind is not reported as serving: GetSPOAStatus names no address, so the metrics show the source down.
func TestASPOAListenerThatCannotBindIsNotReportedServing(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	c := startCore(t, scratchDir(t), "--spoa-listen", taken.Addr().String())
	st := c.post("GetSPOAStatus", `{}`)
	var got spoaStatusResp
	if st.status != http.StatusOK || json.Unmarshal(st.body, &got) != nil || got.Listen != "" {
		t.Fatalf("GetSPOAStatus = %d %s; want no listener reported", st.status, st.body)
	}
}
