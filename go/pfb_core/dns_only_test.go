package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dnsOnlyFlags is the rest of pfSense's command line: every part of Core DNS-only mode leaves out, each with its program.
func dnsOnlyFlags(t *testing.T, dir string) []string {
	t.Helper()
	program := filepath.Join(dir, "program")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho \"$0 $*\" >> '"+dir+"/ran'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"--update-cmd", program, "--update-loop", "--maintenance-cmd", program, "--metrics-cmd", program, "--counters-cmd", program,
		"--resource-dir", filepath.Join(dir, "store"), "--geoip-dir", filepath.Join(dir, "geoip"), "--main-log", filepath.Join(dir, "log", "main.log"),
		"--firewall-events"}
}

// Scenario (#4986): crash-loop safe mode runs pfB-DNS alone. Given pfSense's whole command line and a snapshot on disk, when Core
// starts with --dns-only, then it blocks and forwards as always, and starts no program at a minute boundary.
func TestDNSOnlyModeFiltersWithTheStoredSnapshotAndStartsNoProgram(t *testing.T) {
	var waits atomic.Int32
	was := clockAfter
	clockAfter = func(time.Duration) <-chan time.Time { waits.Add(1); return nil }
	t.Cleanup(func() { clockAfter = was })
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))

	h := startDNSCore(t, dir, nil, append(dnsOnlyFlags(t, dir), "--dns-only")...)

	if !h.blocked("blocked-a.example") {
		t.Error("a name the stored snapshot lists was not blocked")
	}
	if !h.forwarded("free.example") {
		t.Error("a name the snapshot does not list was not forwarded")
	}
	h.stop()
	if n := waits.Load(); n != 0 {
		t.Errorf("a lane waited for %d minute boundaries, want none", n)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "ran")); err == nil {
		t.Errorf("Core ran %q, want no program", b)
	}
}

// Scenario: in DNS-only mode a page can still turn pfB-DNS off and on, and read the settings; what would change the box or start
// work is unavailable, and SPOA is not served.
func TestDNSOnlyModeFollowsTheSettingsAndRefusesEveryOtherChange(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil, append(dnsOnlyFlags(t, dir), "--dns-only")...)

	for method, body := range map[string]string{
		"SaveSettings":        `{"requestId":"a1","expectedRevision":1,"changes":{}}`,
		"StartUpdate":         `{"requestId":"a2"}`,
		"SetTemporaryUnlocks": `{"requestId":"a3","unlocks":[]}`,
	} {
		wantError(t, h.post(method, body), http.StatusServiceUnavailable, "unavailable")
	}
	for _, method := range []string{"GetVersion", "GetSettings", "GetDNSStatus", "PlatformChanged"} {
		if got := h.post(method, `{}`); got.status != http.StatusOK {
			t.Errorf("%s = %d %s, want 200", method, got.status, got.body)
		}
	}
	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"pfbDnsEnabled": false}, nil))
	if got := h.post("SettingsChanged", `{}`); got.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	waitFor(t, func() bool { return h.dnsStatus().Outcome.State == "stopped" })
}

// The SPOA socket an Outpost still hands over is closed: HAProxy must be refused at once, not left waiting on a socket nobody reads.
func TestDNSOnlyModeClosesASPOASocketItIsHanded(t *testing.T) {
	o := &outpostListeners{logf: t.Logf}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	o.spoa.use("127.0.0.1:9", r, "")
	if _, err := r.Stat(); err == nil {
		t.Error("the socket is still open")
	}
}

func TestDNSOnlyModeNeedsPfbDNS(t *testing.T) {
	var stderr strings.Builder
	if code := run(t.Context(), []string{"--socket", "/nonexistent/s", "--state-dir", "/nonexistent/d", "--dns-only"}, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "--dns-only needs --dns-host") {
		t.Errorf("run = %d, %q; want a usage error naming --dns-host", code, stderr.String())
	}
}
