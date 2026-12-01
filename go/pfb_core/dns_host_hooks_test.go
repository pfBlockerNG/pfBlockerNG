package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #4303: an API reply never waits for the gateway: a settings notice or a temporary unlock that comes while the gateway boots
// is answered at once, and reaches the gateway once it serves.
func TestASettingsNoticeAndAnUnlockAreAnsweredWhileTheGatewayBoots(t *testing.T) {
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	store := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(store), set); err != nil {
		t.Fatal(err)
	}
	adapter := newFakeAdapter(t, readReply(t, 1, nil))
	h := startDNSCore(t, dir, "--resource-dir", store, "--settings-backend-cmd", adapter.path)
	let := holdSnapshot(t, h.snapshot)
	flags, err := json.Marshal(map[string]any{"requestId": "r1", "args": gatewayFlags(t, dir)})
	if err != nil {
		t.Fatal(err)
	}
	wantJSON(t, h.post("RestartDNS", string(flags)), 200, `{}`)

	// When a settings notice and an unlock come while the next gateway's boot waits on its snapshot, then each is answered
	adapter.reply(readReply(t, 2, map[string]any{"noAaaa": true}))
	for _, call := range [][2]string{{"SettingsChanged", `{}`}, {"SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL"}]}`}} {
		select {
		case got := <-h.postAsync(call[0], call[1]):
			if got.status != 200 {
				t.Errorf("%s = %d %s, want 200", call[0], got.status, got.body)
			}
		case <-time.After(watchdog):
			t.Errorf("%s waited for the gateway's boot", call[0])
		}
	}
	let()
	waitFor(t, func() bool { return strings.Count(h.stderr.String(), "ready upstream ") == 2 })
}
