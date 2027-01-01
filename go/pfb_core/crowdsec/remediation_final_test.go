package crowdsec

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// #4767: the bouncer sets the request's one remediation: ban when the lists banned (and AppSec is not asked), its decision's type
// otherwise, a captcha it cannot serve (no provider) as ban, and allow for a clean client. Its crowdsec.* variables stay.
func TestTheBouncerSetsTheOneRemediation(t *testing.T) {
	var appSecHits, appSecSays atomic.Int32
	appSecSays.Store(http.StatusOK)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		appSecHits.Add(1)
		w.WriteHeader(int(appSecSays.Load()))
		if appSecSays.Load() == http.StatusForbidden {
			_, _ = w.Write([]byte(`{"action":"ban","http_status":403}`))
		}
	}))
	defer ts.Close()
	cfg := &Config{APIURL: "http://127.0.0.1:8080", APIKey: "k", SPOA: true, AppSecURL: ts.URL, appSecTimeout: 500 * time.Millisecond, AppSecFailureAction: "passthrough"}
	d := newDaemon(cfg, slog.New(slog.DiscardHandler), newFakeTables(), nil, time.Now)
	_ = d.finishPull(context.Background(), true, &streamResponse{New: []decision{
		{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "ip", Value: "198.51.100.9"},
		{ID: 2, Origin: "crowdsec", Type: "captcha", Scope: "ip", Value: "192.0.2.50"},
	}}, nil)
	msg := spoa.Message{Name: "pfb-check", Args: []spoa.KV{{Key: "method", Value: spoa.StringValue("GET")}}}

	for _, tc := range []struct {
		ip       string
		listsBan bool
		permit   bool // a Permit group that goes before CrowdSec has the address
		want     string
		wantCS   string
	}{
		{"198.51.100.9", false, false, "ban", "ban"},
		{"198.51.100.9", false, true, "allow", "bypass"},
		{"192.0.2.50", false, false, "ban", "captcha"},
		{"192.0.2.50", false, true, "allow", "bypass"},
		{"203.0.113.5", false, false, "allow", "bypass"},
		{"203.0.113.5", true, false, "ban", "bypass"},
	} {
		before := appSecHits.Load()
		acts, _ := d.spoa.check(context.Background(), netip.MustParseAddr(tc.ip), msg, tc.listsBan, tc.permit)
		m := actionMap(acts)
		if m["remediation"].String != tc.want || m["crowdsec.remediation"].String != tc.wantCS {
			t.Errorf("%s listsBan=%v permit=%v: remediation %q crowdsec.remediation %q, want %q %q", tc.ip, tc.listsBan, tc.permit, m["remediation"].String, m["crowdsec.remediation"].String, tc.want, tc.wantCS)
		}
		if tc.listsBan && appSecHits.Load() != before {
			t.Errorf("%s: AppSec asked although the lists banned", tc.ip)
		}
	}
	// a Permit group lets the address in, not every request from it
	appSecSays.Store(http.StatusForbidden)
	if acts, blocked := d.spoa.check(context.Background(), netip.MustParseAddr("198.51.100.9"), msg, false, true); !blocked || actionMap(acts)["remediation"].String != "ban" {
		t.Errorf("a request of a permitted address that AppSec refuses: blocked %t, %+v; want a ban", blocked, actionMap(acts))
	}
}
