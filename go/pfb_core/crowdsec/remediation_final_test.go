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
	var appSecHits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		appSecHits.Add(1)
		w.WriteHeader(http.StatusOK)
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
		want     string
		wantCS   string
	}{
		{"198.51.100.9", false, "ban", "ban"},
		{"192.0.2.50", false, "ban", "captcha"},
		{"203.0.113.5", false, "allow", "bypass"},
		{"203.0.113.5", true, "ban", "bypass"},
	} {
		before := appSecHits.Load()
		acts, _ := d.spoa.check(context.Background(), netip.MustParseAddr(tc.ip), msg, tc.listsBan)
		m := actionMap(acts)
		if m["remediation"].String != tc.want || m["crowdsec.remediation"].String != tc.wantCS {
			t.Errorf("%s listsBan=%v: remediation %q crowdsec.remediation %q, want %q %q", tc.ip, tc.listsBan, m["remediation"].String, m["crowdsec.remediation"].String, tc.want, tc.wantCS)
		}
		if tc.listsBan && appSecHits.Load() != before {
			t.Errorf("%s: AppSec asked although the lists banned", tc.ip)
		}
	}
}
