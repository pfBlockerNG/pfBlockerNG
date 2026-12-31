package update

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Scenario: an ip-holes body that cannot be read stops no Update, and the Update says so.
//
// GIVEN Core holds an unlock of 93.184.217.1, and then its ip-holes body is damaged on disk
// WHEN an apply Update runs
// THEN it runs, and its request names the issue ip_unlocks_unreadable for ip-holes.
func TestAnUnreadableIPUnlockBodyIsAnIssueOfTheUpdate(t *testing.T) {
	t.Parallel()
	now := time.Now().Truncate(time.Second)
	fx := newLoopFixture(t)
	fx.pinNow(now)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	row := holeRow("93.184.217.1", "pfB_Abuse_v4", now.Add(time.Minute))
	if _, err := fx.storeOf().Publish(IPHolesID, []string{row}, nil); err != nil {
		t.Fatal(err)
	}
	damaged := 0
	_ = filepath.WalkDir(fx.store, func(path string, d fs.DirEntry, err error) error {
		if b, rerr := os.ReadFile(path); err == nil && !d.IsDir() && rerr == nil && bytes.Contains(b, []byte(row)) {
			damaged++
			return os.WriteFile(path, bytes.ReplaceAll(b, []byte("217"), []byte("218")), 0o600)
		}
		return nil
	})
	if damaged == 0 {
		t.Fatal("no ip-holes body was found to damage")
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatalf("an apply over an unreadable ip-holes body = %v, want it to run", err)
	}
	issues, _ := json.Marshal(fx.request(t)["issues"])
	if !strings.Contains(string(issues), `"code":"ip_unlocks_unreadable"`) || !strings.Contains(string(issues), `"resource":"ip-holes"`) {
		t.Errorf("request issues = %s, want ip_unlocks_unreadable", issues)
	}
}
