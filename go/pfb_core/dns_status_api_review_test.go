package main

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (#4459 review): SettingsChanged names the Core instance beside the generation, so an apply waits on the pair from one
// answer; another Core has another instance.
// Given two Cores,
// When each is told SettingsChanged,
// Then its answer names its GetDNSStatus instance, and the two instances differ.
func TestSettingsChangedNamesTheInstanceItsGenerationBelongsTo(t *testing.T) {
	var seen []string
	for _, core := range []string{"first", "second"} { // a subtest each: one Core in this process at a time
		t.Run(core, func(t *testing.T) {
			dir := scratchDir(t)
			writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
			h := startDNSCore(t, dir, nil)
			got := h.post("SettingsChanged", `{}`)
			var answer struct {
				DNSInstance string `json:"dnsInstance"`
			}
			if got.status != 200 || json.Unmarshal(got.body, &answer) != nil {
				t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
			}
			if st := h.dnsStatus(); answer.DNSInstance != st.Instance {
				t.Errorf("SettingsChanged dnsInstance = %q, GetDNSStatus instance %q: want the same", answer.DNSInstance, st.Instance)
			}
			seen = append(seen, answer.DNSInstance)
		})
	}
	if len(seen) != 2 {
		t.Fatalf("instances seen: %q", seen)
	}
	if seen[0] == seen[1] {
		t.Errorf("two Cores share the instance %q", seen[0])
	}
}

// Scenario (#4459 review): a bypass for an IPv6 client spelled in another valid form still bypasses that client.
// Given DNSBL Control on and a listed name blocked for ::1,
// When AddBypass names ::1 as 0:0:0:0:0:0:0:1, and RemoveBypass then names it as 0::1,
// Then ::1 is bypassed, and then blocked again.
func TestABypassAppliesToTheClientWhateverSpellingNamesIt(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, map[string]any{"control": true})
	_, port, err := net.SplitHostPort(h.addr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "listening udp+tcp [::1]:"+port) {
		t.Fatalf("STUCK/ENVIRONMENT: the gateway does not listen on [::1]:%s; Core's log:\n%s", port, h.stderr.String())
	}
	h.addr = net.JoinHostPort("::1", port)
	if !h.blocked("blocked-a.example") {
		t.Fatal("before: blocked-a.example is not blocked for ::1")
	}
	if got := h.control("AddBypass", `,"ip":"0:0:0:0:0:0:0:1"`); got.status != 200 || h.blocked("blocked-a.example") {
		t.Errorf("AddBypass 0:0:0:0:0:0:0:1 = %d %s; want ::1 bypassed", got.status, got.body)
	}
	if got := h.control("RemoveBypass", `,"ip":"0::1"`); got.status != 200 || !h.blocked("blocked-a.example") {
		t.Errorf("RemoveBypass 0::1 = %d %s; want ::1 blocked again", got.status, got.body)
	}
}

// Scenario (#4459 review): a parameter a control method does not take is refused as unknown, whatever its value.
// When DNSBLEnable or RemoveBypass gets seconds, or DNSBLDisable or DNSBLEnable gets ip,
// Then the answer is 400 naming that field as an unknown parameter, and nothing changed.
func TestAControlMethodRefusesAParameterItDoesNotTake(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, map[string]any{"control": true})
	for _, c := range []struct{ method, params, field string }{
		{"DNSBLEnable", `,"seconds":30`, "seconds"},
		{"RemoveBypass", `,"ip":"127.0.0.1","seconds":30`, "seconds"},
		{"DNSBLDisable", `,"ip":"127.0.0.1"`, "ip"},
		{"DNSBLEnable", `,"ip":"127.0.0.1"`, "ip"},
	} {
		got := h.control(c.method, c.params)
		if got.status != 400 || !strings.Contains(string(got.body), `{"field":"`+c.field+`","message":"unknown parameter"}`) {
			t.Errorf("%s%s = %d %s, want 400 with %s an unknown parameter", c.method, c.params, got.status, got.body, c.field)
		}
	}
	if !h.blocked("blocked-a.example") {
		t.Error("a refused command changed the decider: blocked-a.example is not blocked")
	}
}
