package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// dnsStatus is GetDNSStatus's answer (#4459), with the applied status kept raw so that a test can look for a key in it.
type dnsStatus struct {
	Instance   string `json:"instance"`
	Generation uint64 `json:"generation"`
	Outcome    struct {
		State      string `json:"state"`
		Generation uint64 `json:"generation"`
		Error      string `json:"error"`
	} `json:"outcome"`
	Status map[string]json.RawMessage `json:"status"`
	DNSBL  *struct {
		Entries int `json:"entries"`
		Regex   int `json:"regex"`
		Rejects []struct {
			Feed  string `json:"feed"`
			Group string `json:"group"`
			Shape int    `json:"shape"`
		} `json:"rejects"`
		Ledger []struct {
			Facility, Item, Stage, Message string
		} `json:"ledger"`
	} `json:"dnsbl"`
	ZTA struct {
		State string `json:"state"`
		Error string `json:"error"`
	} `json:"zta"`
}

func (h *dnsHost) dnsStatus() dnsStatus {
	h.t.Helper()
	got := h.post("GetDNSStatus", `{}`)
	var st dnsStatus
	if got.status != 200 || json.Unmarshal(got.body, &st) != nil {
		h.t.Fatalf("GetDNSStatus = %d %s, want 200 and the DNS status", got.status, got.body)
	}
	return st
}

// told sends SettingsChanged and returns the reconfigure generation it named.
func (h *dnsHost) told() uint64 {
	h.t.Helper()
	got := h.post("SettingsChanged", `{}`)
	var answer struct {
		DNSGeneration uint64 `json:"dnsGeneration"`
	}
	if got.status != 200 || json.Unmarshal(got.body, &answer) != nil || answer.DNSGeneration == 0 {
		h.t.Fatalf("SettingsChanged = %d %s, want a dnsGeneration", got.status, got.body)
	}
	return answer.DNSGeneration
}

// Scenario (#4459): GetDNSStatus names this Core's instance, the generation applied and the outcome serving, carries the applied
// status without the executable's path, and what the decider loaded: its entry and regex counts.
func TestGetDNSStatusNamesTheInstanceTheGenerationAppliedAndWhatTheDeciderLoaded(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example", "blocked-b.example"))
	h := startDNSCore(t, dir, nil)

	generation := h.reconfigure()
	st := h.dnsStatus()
	if !regexp.MustCompile(`\A[0-9a-f]{32}\z`).MatchString(st.Instance) {
		t.Errorf("instance = %q, want 32 lower-case hex digits", st.Instance)
	}
	if st.Generation < generation || st.Outcome.State != "serving" || st.Outcome.Generation < generation || st.Outcome.Error != "" {
		t.Errorf("generation %d, outcome %+v; want generation %d or newer applied and serving", st.Generation, st.Outcome, generation)
	}
	if string(st.Status["ready"]) != "true" {
		t.Errorf("status.ready = %s, want true: %v", st.Status["ready"], st.Status)
	}
	if _, has := st.Status["executable"]; has {
		t.Errorf("the status names the executable's path: %s", st.Status["executable"])
	}
	if st.DNSBL == nil || st.DNSBL.Entries != 2 || st.DNSBL.Regex != 0 {
		t.Errorf("dnsbl = %+v, want 2 entries and 0 regex patterns loaded", st.DNSBL)
	}
	if again := h.dnsStatus(); again.Instance != st.Instance {
		t.Errorf("the instance changed from %s to %s within one Core", st.Instance, again.Instance)
	}
}

// Scenario (#4459): settings that serve no DNS stop the gateway: the outcome is stopped for the generation that stopped it, and no
// applied status is reported.
func TestGetDNSStatusReportsTheStopTheSettingsMade(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	if st := h.dnsStatus(); st.Outcome.State != "serving" {
		t.Fatalf("before: outcome %+v, want serving", st.Outcome)
	}

	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"pfbDnsEnabled": false}, nil))
	generation := h.told()
	var st dnsStatus
	waitFor(t, func() bool { st = h.dnsStatus(); return st.Outcome.Generation >= generation })
	if st.Outcome.State != "stopped" || st.Status != nil {
		t.Errorf("after the stop: outcome %+v, status %v; want stopped and no status", st.Outcome, st.Status)
	}
}

// Scenario (#4459): a restart for a new Listen Port that cannot be bound fails: the outcome is failed for that generation, with the
// start's error, and the applied generation stays the one served before.
func TestGetDNSStatusReportsAFailedStartWithItsError(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	before := h.reconfigure()

	taken, err := net.ListenPacket("udp", ":0") // every address, IPv4 and IPv6: the gateway listens on 127.0.0.1 and ::1
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.LocalAddr().(*net.UDPAddr).Port
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)
	generation := h.told()
	var st dnsStatus
	waitFor(t, func() bool { st = h.dnsStatus(); return st.Outcome.Generation >= generation })
	if st.Outcome.State != "failed" || !strings.Contains(st.Outcome.Error, "no address could be bound") || st.Generation != before {
		t.Errorf("outcome %+v, generation %d; want failed with the bind error and generation %d still the one applied",
			st.Outcome, st.Generation, before)
	}
}

// Scenario (#4459): a snapshot file the decider cannot load is in the status ledger GetDNSStatus carries.
func TestGetDNSStatusCarriesTheLedgerOfASnapshotThatDidNotLoad(t *testing.T) {
	dir := scratchDir(t)
	snapshot := filepath.Join(dir, "state", "dnsbl.snapshot")
	writeSnapshot(t, snapshot, blockingSet("blocked-a.example"))
	if err := os.WriteFile(snapshot, []byte("not a snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil)

	st := h.dnsStatus()
	if st.DNSBL == nil || len(st.DNSBL.Ledger) != 1 || st.DNSBL.Ledger[0].Facility != "dnsbl" || st.DNSBL.Ledger[0].Stage != "parse" ||
		st.DNSBL.Ledger[0].Item != snapshot || st.DNSBL.Ledger[0].Message == "" {
		t.Errorf("dnsbl = %+v, want one open dnsbl parse entry for %s", st.DNSBL, snapshot)
	}
}

// control posts a DNSBL control method and returns its status and body.
func (h *dnsHost) control(method, params string) reply {
	h.t.Helper()
	return h.post(method, `{"requestId":"`+method+strconv.Itoa(int(h.seq.Add(1)))+`"`+params+`}`)
}

// Scenario (#4459): with DNSBL Control on, DNSBLDisable, DNSBLEnable, AddBypass and RemoveBypass each answer once the live decider
// applied the change: the next query already sees it.
func TestDNSBLControlMethodsAnswerOnceTheLiveDeciderAppliedTheChange(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, map[string]any{"control": true})
	if !h.blocked("blocked-a.example") {
		t.Fatal("before: blocked-a.example is not blocked")
	}
	steps := []struct {
		method, params string
		blocked        bool
	}{
		{"DNSBLDisable", ``, false},
		{"DNSBLEnable", ``, true},
		{"AddBypass", `,"ip":"127.0.0.1"`, false},
		{"RemoveBypass", `,"ip":"127.0.0.1"`, true},
	}
	for _, s := range steps {
		if got := h.control(s.method, s.params); got.status != 200 || !strings.Contains(string(got.body), `"applied":true`) {
			t.Fatalf("%s = %d %s, want 200 and applied", s.method, got.status, got.body)
		}
		if got := h.blocked("blocked-a.example"); got != s.blocked {
			t.Errorf("after %s: blocked %t, want %t", s.method, got, s.blocked)
		}
	}

	if got := h.control("DNSBLDisable", `,"seconds":1`); got.status != 200 || h.blocked("blocked-a.example") {
		t.Fatalf("DNSBLDisable for 1 s = %d %s; want blocking off at once", got.status, got.body)
	}
	waitFor(t, func() bool { return h.blocked("blocked-a.example") })
}

// Scenario (#4459): the control methods keep today's validation: lifetimes of 1 to 3600 s and a bypass IP that is an address; DNSBL
// Control off in the settings refuses every command.
func TestDNSBLControlMethodsRefuseWhatTodaysValidationRefuses(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, map[string]any{"control": true})
	for _, c := range []struct{ method, params, field string }{
		{"DNSBLDisable", `,"seconds":0`, "seconds"},
		{"DNSBLDisable", `,"seconds":3601`, "seconds"},
		{"AddBypass", `,"ip":"127.0.0.1","seconds":3601`, "seconds"},
		{"AddBypass", `,"ip":"999.1.1.1"`, "ip"},
		{"AddBypass", ``, "ip"},
		{"RemoveBypass", `,"ip":"not-an-ip"`, "ip"},
	} {
		got := h.control(c.method, c.params)
		if got.status != 400 || !strings.Contains(string(got.body), `"field":"`+c.field+`"`) {
			t.Errorf("%s%s = %d %s, want 400 on %s", c.method, c.params, got.status, got.body, c.field)
		}
	}
	if !h.blocked("blocked-a.example") {
		t.Error("a refused command changed the decider: blocked-a.example is not blocked")
	}

	h.stop()
	off := startDNSCore(t, scratchDirWith(t, dir), nil)
	if got := off.control("DNSBLDisable", ``); got.status != 409 || !off.blocked("blocked-a.example") {
		t.Errorf("DNSBLDisable with DNSBL Control off = %d %s, want 409 and blocking on", got.status, got.body)
	}
}

// scratchDirWith is a new scratch directory with from's snapshot.
func scratchDirWith(t *testing.T, from string) string {
	t.Helper()
	dir := scratchDir(t)
	b, err := os.ReadFile(filepath.Join(from, "state", "dnsbl.snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "dnsbl.snapshot"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Scenario (#5744): GetDNSStatus says what became of pfB-ZTA's rules: refused, with why, while the firewall does not take them, as on this
// host, which has no Outpost. The user is told once that lasts.
func TestGetDNSStatusTellsWhatBecameOfTheZTARules(t *testing.T) {
	h := startDNSCore(t, scratchDir(t), nil)
	h.reconfigure()
	if zta := h.dnsStatus().ZTA; zta.State != "pending" || zta.Error != "" {
		t.Errorf("before an Outpost carried anything out it says %+v; want pending", zta)
	}
	facts := filepath.Join(h.adapter.dir, "facts")
	b, err := os.ReadFile(facts)
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, facts, strings.Replace(string(b), `"lo0":{`, `"lo0":{"device":"lo",`, 1), 0o600)
	if got := h.post("PlatformChanged", `{}`); got.status != 200 {
		t.Fatalf("PlatformChanged = %d %s", got.status, got.body)
	}
	h.adapter.reply(dnsReadReply(t, 2, nil, map[string]any{"ztaMode": "enforce", "ztaInterfaces": "lo0"}))
	h.reconfigure()
	waitFor(t, func() bool { return h.dnsStatus().ZTA.State == "refused" })
	if zta := h.dnsStatus().ZTA; zta.Error == "" {
		t.Errorf("a firewall that takes no rules: it says %+v; want why", zta)
	}
	waitFor(t, func() bool {
		b, _ := os.ReadFile(filepath.Join(h.adapter.dir, "notices"))
		return strings.Contains(string(b), `"op":"zta_notice"`)
	})
}
