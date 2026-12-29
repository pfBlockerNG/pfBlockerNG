package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (#4986): the administrator is told while pfB-DNS does not serve what the last Update built.
// Given a DNSBL snapshot that does not load, with or without a previous one that does,
// When Core starts, and when an Update then writes a good one,
// Then a notice says what clients get, and closes.
func TestADamagedSnapshotIsToldInANoticeUntilTheNextUpdate(t *testing.T) {
	holdQuarters(t)
	for name, c := range map[string]struct {
		previous bool
		says     string
	}{
		"the previous one loads": {true, "previous DNSBL snapshot"},
		"none loads":             {false, "SERVFAIL"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratchDir(t)
			path := filepath.Join(dir, "state", "dnsbl.snapshot")
			writeSnapshot(t, path, blockingSet("old.example"))
			if c.previous {
				writeSnapshot(t, path, blockingSet("lost.example"))
			}
			replaceFile(t, path, "damaged", 0o600)
			f := newFakeUpdate(t)
			h := startDNSCore(t, dir, nil, "--update-cmd", f.path)
			waitFor(t, func() bool { return strings.Contains(h.snapshotNotice(), c.says) })
			if blocked := h.blocked("old.example"); blocked != c.previous {
				t.Errorf("old.example blocked %t, want %t", blocked, c.previous)
			}
			// the query above is the firewall's own, which is always answered; a client's is not
			got := h.post("SimulateTraffic", `{"target":"other.example","client":"192.0.2.7"}`)
			if refused := strings.Contains(string(got.body), `"rcode":"SERVFAIL"`); got.status != 200 || refused == c.previous {
				t.Errorf("a client gets SERVFAIL %t, want %t: %d %s", refused, !c.previous, got.status, got.body)
			}

			writeSnapshot(t, h.snapshot, blockingSet("new.example"))
			f.release()
			wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
			waitFor(t, func() bool { return strings.Contains(h.snapshotNotice(), `"text":""`) })
		})
	}
}

// snapshotNotice is the notice about the snapshot that Core filed or closed last.
func (h *dnsHost) snapshotNotice() string {
	b, _ := os.ReadFile(filepath.Join(h.adapter.dir, "notices"))
	rows := strings.Split(string(b), "\n")
	for i := len(rows) - 1; i >= 0; i-- {
		if strings.Contains(rows[i], `"op":"dnsbl_notice"`) {
			return rows[i]
		}
	}
	return ""
}

// Scenario (#4986): pfB-DNS that is turned off serves no DNSBL, so nothing is left to tell.
// Given the notice that the previous snapshot is served, When pfB-DNS is turned off, Then the notice closes.
func TestTurningPfbDNSOffClosesTheSnapshotNotice(t *testing.T) {
	holdQuarters(t)
	dir := scratchDir(t)
	path := filepath.Join(dir, "state", "dnsbl.snapshot")
	writeSnapshot(t, path, blockingSet("old.example"))
	writeSnapshot(t, path, blockingSet("lost.example"))
	replaceFile(t, path, "damaged", 0o600)
	h := startDNSCore(t, dir, nil)
	waitFor(t, func() bool { return strings.Contains(h.snapshotNotice(), "previous DNSBL snapshot") })

	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"pfbDnsEnabled": false}, nil))
	if got := h.post("SettingsChanged", `{}`); got.status != 200 {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "stopped: pfB-DNS serves nothing") })
	waitFor(t, func() bool { return strings.Contains(h.snapshotNotice(), `"text":""`) })
}
