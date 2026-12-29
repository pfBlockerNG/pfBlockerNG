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
			last := func() string { // the snapshot notice filed or closed last
				b, _ := os.ReadFile(filepath.Join(h.adapter.dir, "notices"))
				rows := strings.Split(string(b), "\n")
				for i := len(rows) - 1; i >= 0; i-- {
					if strings.Contains(rows[i], `"op":"dnsbl_notice"`) {
						return rows[i]
					}
				}
				return ""
			}
			waitFor(t, func() bool { return strings.Contains(last(), c.says) })
			if blocked := h.blocked("old.example"); blocked != c.previous {
				t.Errorf("old.example blocked %t, want %t", blocked, c.previous)
			}

			writeSnapshot(t, h.snapshot, blockingSet("new.example"))
			f.release()
			wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
			waitFor(t, func() bool { return strings.Contains(last(), `"text":""`) })
		})
	}
}
