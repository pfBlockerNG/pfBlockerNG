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
		}}, false, false)
	}

	if _, blocked := get(""); !blocked || h.d.spoa.blocked.Load() != 1 || h.d.spoa.appsecBlocked.Load() != 0 {
		t.Fatalf("captcha served: blocked %v, counted %d, of these by AppSec %d; want blocked, counted once and not as AppSec's",
			blocked, h.d.spoa.blocked.Load(), h.d.spoa.appsecBlocked.Load())
	}
	passed := h.ask("192.0.2.50", "POST", "", "cf-turnstile-response=good", true)["captcha_cookie"].String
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

	passed := h.ask("192.0.2.50", "POST", "", "cf-turnstile-response=good", true)["captcha_cookie"].String
	if hits.Load() != 0 {
		t.Fatalf("AppSec asked %d times under the captcha; want none", hits.Load())
	}
	if v := h.ask("192.0.2.50", "GET", cookiePair(passed), "", true); v["remediation"].String != "ban" || hits.Load() != 1 {
		t.Errorf("through the captcha, AppSec bans: remediation %q, AppSec asked %d times; want ban after one ask", v["remediation"].String, hits.Load())
	}
}

// AppSec's blocked counter rises only for a request AppSec kept out (#4815): not for one let through on a solved captcha, whether
// AppSec alone asked for the captcha or CrowdSec's lists did first, but still for a ban, a captcha served and a failure denied.
func TestAppSecBlockedCountsOnlyRequestsKeptOut(t *testing.T) {
	const noDecision, listCaptcha = "203.0.113.7", "192.0.2.50"
	for _, c := range []struct {
		name, ip      string
		solved        bool
		status        int
		body, failure string
		want          string
		counted       uint64
	}{
		{"AppSec's captcha, not solved", noDecision, false, 403, `{"action":"captcha"}`, "passthrough", "captcha", 1},
		{"AppSec's captcha, solved", noDecision, true, 403, `{"action":"captcha"}`, "passthrough", "allow", 0},
		{"AppSec's captcha past the lists' captcha, solved", listCaptcha, true, 403, `{"action":"captcha"}`, "passthrough", "allow", 0},
		{"AppSec's ban", noDecision, true, 403, `{"action":"ban"}`, "passthrough", "ban", 1},
		{"AppSec's ban past the lists' captcha", listCaptcha, true, 403, `{"action":"ban"}`, "passthrough", "ban", 1},
		{"AppSec allows", noDecision, true, 200, "", "deny", "allow", 0},
		{"AppSec allows past the lists' captcha", listCaptcha, true, 200, "", "deny", "allow", 0},
		{"a failure denied", noDecision, true, 500, "", "deny", "ban", 1},
		{"a failure denied past the lists' captcha", listCaptcha, true, 500, "", "deny", "ban", 1},
		{"a failure passed through", noDecision, true, 500, "", "passthrough", "allow", 0},
		{"a failure passed through past the lists' captcha", listCaptcha, true, 500, "", "passthrough", "allow", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer ts.Close()
			h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
			cookie := ""
			if c.solved {
				cookie = cookiePair(h.ask(listCaptcha, "POST", "", "cf-turnstile-response=good", true)["captcha_cookie"].String)
			}
			h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 5*time.Second, c.failure, slog.New(slog.DiscardHandler))

			v := h.ask(c.ip, "GET", cookie, "", true)
			st := h.d.statusSPOA()
			if v["remediation"].String != c.want || st.AppSecLookups != 1 || st.AppSecBlocked != c.counted {
				t.Errorf("remediation %q, AppSec asked %d times, counted blocked %d; want %q, 1 and %d",
					v["remediation"].String, st.AppSecLookups, st.AppSecBlocked, c.want, c.counted)
			}
		})
	}
}
