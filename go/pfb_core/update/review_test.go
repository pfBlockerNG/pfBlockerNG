package update

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#1617): a Group Policy uses a group that blocks a name, a Custom Source of Baseline permits it, and Alerts unlocked it. An
// Update keeps the unlock until its expiry: Baseline's Permit may not lift the policy's block.
func TestABuildKeepsTheUnlockOfANameAPolicyMayDeny(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	staged(t, s, "Keep", "denied.example")
	set := permitting(t, s, dnsblSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Keep", "enabled", "deny"))}, dnsblPolicy(nil)), "denied.example")
	set["policy/clients"] = map[string]any{"policies": []any{map[string]any{"id": "p", "enabled": true, "dnsblGroups": []any{map[string]any{"group": "G"}}}}}
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: set}); err != nil {
		t.Fatal(err)
	}
	unlock := dnsbl.Unlock{Domain: "denied.example", Type: "DNSBL", Expires: time.Now().Add(time.Hour).Unix()}
	if _, ok, err := dnsbl.SetUnlocks(s.Store, []dnsbl.Unlock{unlock}); !ok || err != nil {
		t.Fatalf("SetUnlocks = %t, %v", ok, err)
	}
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: set}); err != nil {
		t.Fatal(err)
	}
	if got, err := dnsbl.Unlocks(s.Store); err != nil || !slices.Equal(got, []dnsbl.Unlock{unlock}) {
		t.Errorf("Unlocks = %v, %v; want %v", got, err, unlock)
	}
}

// Scenario (#1617): only an Update that builds the DNSBL snapshot says that the bypass list becomes a Group Policy: an IP Update
// builds none.
func TestOnlyADNSBLUpdateAnnouncesTheBypassMigration(t *testing.T) {
	t.Parallel()
	for scope, want := range map[string]bool{"ip": false, "dnsbl": true} {
		fx := newLoopFixture(t)
		fx.settings["dns"]["groupPolicy"], fx.settings["dns"]["groupPolicyBypassList"] = true, []any{map[string]any{"cidr": "192.0.2.1"}}
		fx.reply(t)
		if _, err := fx.run(t, Request{Trigger: "manual", Scope: scope, Force: "none"}); err != nil {
			t.Fatal(err)
		}
		if log, _ := os.ReadFile(fx.log.Name()); strings.Contains(string(log), "becomes the Group Policy") != want {
			t.Errorf("a %s Update says the DNSBL bypass list becomes the Group Policy: %t, want %t", scope, !want, want)
		}
	}
}

// Scenario (#1617): with DNSBL off, a DNSBL Update writes no DNSBL snapshot, so it does not say that the bypass list becomes a Group
// Policy.
func TestAnUpdateWithDNSBLOffDoesNotAnnounceTheBypassMigration(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["dns"]["groupPolicy"], fx.settings["dns"]["groupPolicyBypassList"] = true, []any{map[string]any{"cidr": "192.0.2.1"}}
	fx.settings["policy/dnsbl"]["enabled"] = false
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	if log, _ := os.ReadFile(fx.log.Name()); strings.Contains(string(log), "becomes the Group Policy") {
		t.Error("with DNSBL off, the Update says the DNSBL bypass list becomes the Group Policy")
	}
	if _, err := os.Stat(filepath.Join(fx.state, "dnsbl.snapshot")); err == nil {
		t.Error("with DNSBL off, the Update wrote a DNSBL snapshot")
	}
}
