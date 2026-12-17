package crowdsec

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// A client through its captcha is let in: CrowdSec did not block it, so neither its counters nor the listener's count it (#4767).
func TestAClientThroughItsCaptchaIsNotCountedBlocked(t *testing.T) {
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	ip := netip.MustParseAddr("192.0.2.50")
	get := func(cookie string) ([]spoa.Action, bool) {
		hdrs := "Host: example.com\r\n"
		if cookie != "" {
			hdrs += "Cookie: " + cookie + "\r\n"
		}
		return h.d.spoa.check(context.Background(), ip, spoa.Message{Name: "pfb-check", Args: []spoa.KV{
			{Key: "method", Value: spoa.StringValue("GET")},
			{Key: "url", Value: spoa.StringValue("/")},
			{Key: "headers", Value: spoa.BinaryValue([]byte(hdrs + "\r\n"))},
		}}, false)
	}

	if _, blocked := get(""); !blocked || h.d.spoa.blocked.Load() != 1 {
		t.Fatalf("captcha served: blocked %v, counted %d; want blocked and counted once", blocked, h.d.spoa.blocked.Load())
	}
	pending := h.ask("192.0.2.50", "GET", "", "", true)["captcha_cookie"].String
	passed := h.ask("192.0.2.50", "POST", cookiePair(pending), "cf-turnstile-response=good", true)["captcha_cookie"].String
	counted := h.d.spoa.blocked.Load()

	if _, blocked := get(cookiePair(passed)); blocked || h.d.spoa.blocked.Load() != counted {
		t.Errorf("through the captcha: blocked %v, counted %d more; want allowed and not counted", blocked, h.d.spoa.blocked.Load()-counted)
	}
}

// Through its captcha, the client's requests still go to AppSec, as with CrowdSec's bouncer; under the captcha they do not (#4767).
func TestAppSecChecksAClientThroughItsCaptcha(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"ban","http_status":403}`))
	}))
	defer ts.Close()
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 500*time.Millisecond, "passthrough", slog.New(slog.DiscardHandler))

	pending := h.ask("192.0.2.50", "GET", "", "", true)["captcha_cookie"].String
	passed := h.ask("192.0.2.50", "POST", cookiePair(pending), "cf-turnstile-response=good", true)["captcha_cookie"].String
	if hits.Load() != 0 {
		t.Fatalf("AppSec asked %d times under the captcha; want none", hits.Load())
	}
	if v := h.ask("192.0.2.50", "GET", cookiePair(passed), "", true); v["remediation"].String != "ban" || hits.Load() != 1 {
		t.Errorf("through the captcha, AppSec bans: remediation %q, AppSec asked %d times; want ban after one ask", v["remediation"].String, hits.Load())
	}
}
