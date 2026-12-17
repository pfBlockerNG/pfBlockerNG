package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// #4767: every request gets one txn.pfb.remediation. A list hit is ban; CrowdSec, while it answers, sets it from its own decision and
// learns whether the lists banned.
func TestEveryRequestGetsOneRemediation(t *testing.T) {
	dbDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dbDir, "deny"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "deny", "FireHOL_L1_v4.txt"), []byte("198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ask := func(eng *spoaEngine, ip string) []spoa.Action {
		t.Helper()
		acts, _, err := eng.Handle(context.Background(), []spoa.Message{{
			Name: "pfb-check",
			Args: []spoa.KV{{Key: "src-ip", Value: spoa.IPValue(netip.MustParseAddr(ip))}},
		}})
		if err != nil {
			t.Fatalf("Handle(%s): %v", ip, err)
		}
		return acts
	}
	remediations := func(acts []spoa.Action) []string {
		var out []string
		for _, a := range acts {
			if a.Name == "remediation" {
				out = append(out, a.Value.String)
			}
		}
		return out
	}

	lists := newSPOAEngine(context.Background(), dbDir, nil, "", true, nil)
	lists.Reload()
	for ip, want := range map[string]string{"198.51.100.7": "ban", "203.0.113.1": "allow"} {
		if got := remediations(ask(lists, ip)); len(got) != 1 || got[0] != want {
			t.Errorf("lists only, %s: remediation %v, want [%s]", ip, got, want)
		}
	}

	var told []bool
	both := newSPOAEngine(context.Background(), dbDir, nil, "", true, nil)
	both.Reload()
	both.crowdSec = func(_ context.Context, _ netip.Addr, _ spoa.Message, listsBan bool) ([]spoa.Action, bool) {
		told = append(told, listsBan)
		return []spoa.Action{spoa.SetTxnVar("remediation", spoa.StringValue("captcha"))}, true
	}
	for _, ip := range []string{"198.51.100.7", "203.0.113.1"} {
		if got := remediations(ask(both, ip)); len(got) != 1 || got[0] != "captcha" {
			t.Errorf("with CrowdSec, %s: remediation %v, want CrowdSec's alone", ip, got)
		}
	}
	if len(told) != 2 || !told[0] || told[1] {
		t.Fatalf("CrowdSec told listsBan %v, want [true false]", told)
	}
}
