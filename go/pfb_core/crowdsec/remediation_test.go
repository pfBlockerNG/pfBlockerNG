package crowdsec

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// #4767: a ban wins over a captcha that covers the same client, whatever the prefix lengths, and a captcha never reaches the pf tables.
func TestBanWinsOverACaptchaAndCaptchasStayOutOfTheTables(t *testing.T) {
	cfg := &Config{APIURL: "http://127.0.0.1:8080", APIKey: "k", SPOA: true, appSecTimeout: 500 * time.Millisecond, AppSecFailureAction: "passthrough"}
	tables := newFakeTables()
	d := newDaemon(cfg, slog.New(slog.DiscardHandler), tables, nil, time.Now)
	_ = d.finishPull(context.Background(), true, &streamResponse{New: []decision{
		{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "range", Value: "203.0.113.0/24"},
		{ID: 2, Origin: "crowdsec", Type: "captcha", Scope: "ip", Value: "203.0.113.77"},
		{ID: 3, Origin: "crowdsec", Type: "captcha", Scope: "range", Value: "198.51.100.0/24"},
		{ID: 4, Origin: "crowdsec", Type: "ban", Scope: "ip", Value: "198.51.100.9"},
		{ID: 5, Origin: "crowdsec", Type: "captcha", Scope: "ip", Value: "192.0.2.50"},
	}}, nil)

	for ip, want := range map[string]string{"203.0.113.77": "ban", "198.51.100.9": "ban", "198.51.100.10": "captcha", "192.0.2.50": "captcha"} {
		acts, _ := d.spoa.check(context.Background(), netip.MustParseAddr(ip), spoa.Message{Name: "pfb-check"}, false, false)
		if got := actionMap(acts)["crowdsec.remediation"].String; got != want {
			t.Errorf("%s: remediation %q, want %q", ip, got, want)
		}
	}
	got := tables.tables[tableV4]
	slices.Sort(got)
	if want := []string{"198.51.100.9", "203.0.113.0/24"}; !slices.Equal(got, want) {
		t.Fatalf("%s = %v, want the bans alone %v", tableV4, got, want)
	}
}
