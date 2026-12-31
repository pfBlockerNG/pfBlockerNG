package decider

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// requireCode fails unless part, as f reports it, has code as its reasonCode, and a value of the code in its English for each name in params
// (issue #6462).
func requireCode(t *testing.T, f *Frontend, part, code string, params ...string) {
	t.Helper()
	for _, p := range f.Degraded() {
		if p.Part != part {
			continue
		}
		wire, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			ReasonCode   string            `json:"reasonCode"`
			ReasonParams map[string]string `json:"reasonParams"`
		}
		if err := json.Unmarshal(wire, &got); err != nil {
			t.Fatalf("%s: %v", wire, err)
		}
		if got.ReasonCode != code || len(got.ReasonParams) != len(params) {
			t.Errorf("%s has the code %q with %q, want %q with %q", part, got.ReasonCode, got.ReasonParams, code, params)
		}
		for _, name := range params {
			if value := got.ReasonParams[name]; value == "" || !strings.Contains(p.Reason, value) {
				t.Errorf("%s: {%s} is %q, want a part of the reason %q", part, name, value, p.Reason)
			}
		}
		return
	}
	t.Errorf("%s is not reported: %+v", part, f.Degraded())
}

func openAt(t *testing.T, snapshot string, dns, policy map[string]any) *Frontend {
	t.Helper()
	return openOK(t, Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: snapshot, DNS: dns, Policy: policy})
}

// Each way in which the DNSBL is not the one of the last Update has a code of its own: what clients get differs.
func TestEachStateOfTheDNSBLHasACode(t *testing.T) {
	dns, policy := coretest.Settings()
	t.Run("before the first Update", func(t *testing.T) {
		requireCode(t, openAt(t, filepath.Join(t.TempDir(), "dnsbl.snapshot"), dns, policy), partDNSBL, "dnsbl_snapshot_missing", "detail")
	})
	t.Run("the previous one is served", func(t *testing.T) {
		path := twoGenerations(t)
		damage(t, path)
		requireCode(t, openAt(t, path, dns, policy), partDNSBL, "dnsbl_snapshot_previous", "detail")
	})
	t.Run("neither loads", func(t *testing.T) {
		path := twoGenerations(t)
		damage(t, path)
		damage(t, path+previousSuffix)
		requireCode(t, openAt(t, path, dns, policy), partDNSBL, "dnsbl_snapshot_unusable", "detail", "previous")
	})
}

func TestSettingsThatDoNotReadHaveACode(t *testing.T) {
	rlQuietLog(t)
	atStart := openOK(t, Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), DNS: map[string]any{}, Policy: map[string]any{}})
	requireCode(t, atStart, partDNSBL, "dnsbl_settings_missing", "detail")
	requireCode(t, atStart, partDNSBLSettings, "dnsbl_settings_unread", "detail")

	dns, policy := coretest.Settings()
	later := openAt(t, twoGenerations(t), dns, policy)
	if err := later.SetSettings(map[string]any{}, map[string]any{}); err == nil {
		t.Fatal("SetSettings took settings that do not read")
	}
	requireCode(t, later, partDNSBLSettings, "dnsbl_settings_unread", "detail")
}

func TestAStatisticsDatabaseThatDoesNotOpenHasACode(t *testing.T) {
	requireCode(t, newFrontend(statsOutageModule(t)), partStatistics, "statistics_unopened", "database")
}
