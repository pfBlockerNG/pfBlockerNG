package crowdsec

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// captchaHarness is a bouncer with captcha decisions for 192.0.2.50, a ban for 198.51.100.9, Turnstile as the provider and a fake
// verification endpoint that accepts the answer "good".
type captchaHarness struct {
	t        *testing.T
	d        *daemon
	verified atomic.Int32
	asked    atomic.Value // url.Values of the last verification, as a string
	now      time.Time
}

func newCaptchaHarness(t *testing.T, keyFile string) *captchaHarness {
	t.Helper()
	h := &captchaHarness{t: t, now: time.Unix(1_800_000_000, 0)}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.verified.Add(1)
		_ = r.ParseForm()
		h.asked.Store(r.PostForm.Encode())
		if r.PostForm.Get("response") == "good" && r.PostForm.Get("secret") == "the-secret" {
			_, _ = w.Write([]byte(`{"success":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	t.Cleanup(ts.Close)
	cfg := &Config{APIURL: "http://127.0.0.1:8080", APIKey: "k", SPOA: true, appSecTimeout: 500 * time.Millisecond, AppSecFailureAction: "passthrough",
		CaptchaProvider: "turnstile", CaptchaSiteKey: "the-site-key", CaptchaSecret: "the-secret", CaptchaKeyFile: keyFile}
	h.d = newDaemon(cfg, slog.New(slog.DiscardHandler), newFakeTables(), nil, time.Now)
	if h.d.spoa.captcha == nil {
		t.Fatal("captcha not set up from the Config")
	}
	h.d.spoa.captcha.verifyURL = ts.URL
	h.d.spoa.captcha.now = func() time.Time { return h.now }
	_ = h.d.finishPull(context.Background(), true, &streamResponse{New: []decision{
		{ID: 1, Origin: "crowdsec", Type: "ban", Scope: "ip", Value: "198.51.100.9"},
		{ID: 2, Origin: "crowdsec", Type: "captcha", Scope: "ip", Value: "192.0.2.50"},
	}}, nil)
	return h
}

// ask sends one HTTP request's SPOA message: headers as HAProxy's req.hdrs, an optional form body, over TLS or not.
func (h *captchaHarness) ask(ip, method, cookie, body string, tls bool) map[string]spoa.Value {
	h.t.Helper()
	hdrs := "Host: example.com\r\nUser-Agent: test\r\n"
	if cookie != "" {
		hdrs += "Cookie: other=1; " + cookie + "\r\n"
	}
	args := []spoa.KV{
		{Key: "method", Value: spoa.StringValue(method)},
		{Key: "url", Value: spoa.StringValue("/page?x=1")},
		{Key: "headers", Value: spoa.BinaryValue([]byte(hdrs + "\r\n"))},
		{Key: "ssl", Value: spoa.BoolValue(tls)},
	}
	if body != "" {
		args[2].Value = spoa.BinaryValue([]byte(hdrs + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"))
		args = append(args, spoa.KV{Key: "body", Value: spoa.BinaryValue([]byte(body))})
	}
	acts, _ := h.d.spoa.check(context.Background(), netip.MustParseAddr(ip), spoa.Message{Name: "pfb-check", Args: args}, false)
	return actionMap(acts)
}

// cookiePair is the name=value part of a Set-Cookie value.
func cookiePair(setCookie string) string { return strings.SplitN(setCookie, ";", 2)[0] }

func TestCaptchaFlowLikeCrowdSecsBouncer(t *testing.T) {
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))

	// A client under a captcha gets the page's variables and a pending cookie.
	v := h.ask("192.0.2.50", "GET", "", "", true)
	if v["remediation"].String != "captcha" || v["captcha_site_key"].String != "the-site-key" ||
		v["captcha_frontend_js"].String != "https://challenges.cloudflare.com/turnstile/v0/api.js" || v["captcha_frontend_key"].String != "cf-turnstile" {
		t.Fatalf("first visit: %+v; want the captcha and the page's variables", v)
	}
	pending := v["captcha_cookie"].String
	for _, attr := range []string{"pfb_captcha=", "Path=/", "HttpOnly", "SameSite=Lax", "Secure", "Max-Age=1800"} {
		if !strings.Contains(pending, attr) {
			t.Fatalf("pending cookie %q lacks %q", pending, attr)
		}
	}
	if _, set := v["redirect"]; set {
		t.Fatal("redirect set before a solved captcha")
	}
	if plain := h.ask("192.0.2.50", "GET", "", "", false)["captcha_cookie"].String; strings.Contains(plain, "Secure") {
		t.Fatalf("cookie %q is Secure on plain HTTP", plain)
	}

	// The pending cookie alone does not pass, and a tampered one is a new pending one.
	if v = h.ask("192.0.2.50", "GET", cookiePair(pending), "", true); v["remediation"].String != "captcha" {
		t.Fatalf("pending cookie: %+v; want the captcha", v)
	}
	if v = h.ask("192.0.2.50", "GET", cookiePair(pending)+"x", "", true); v["remediation"].String != "captcha" || v["captcha_cookie"].String == "" {
		t.Fatalf("tampered cookie: %+v; want the captcha and a new cookie", v)
	}

	// A wrong answer is checked with the provider and refused.
	if v = h.ask("192.0.2.50", "POST", cookiePair(pending), "cf-turnstile-response=bad", true); v["remediation"].String != "captcha" || h.verified.Load() != 1 {
		t.Fatalf("wrong answer: %+v verified=%d; want the captcha after one check", v, h.verified.Load())
	}
	if _, set := v["redirect"]; set {
		t.Fatal("redirect set after a wrong answer")
	}

	// The right answer: the provider is asked with the secret, the answer and the client, and the client is redirected with a passed cookie.
	v = h.ask("192.0.2.50", "POST", cookiePair(pending), "cf-turnstile-response=good", true)
	if v["remediation"].String != "allow" || v["redirect"].String != "/page?x=1" || h.verified.Load() != 2 {
		t.Fatalf("right answer: %+v verified=%d; want allow and a redirect", v, h.verified.Load())
	}
	if asked, _ := h.asked.Load().(string); asked != "remoteip=192.0.2.50&response=good&secret=the-secret" {
		t.Fatalf("provider asked %q", asked)
	}
	passed := v["captcha_cookie"].String
	if !strings.Contains(passed, "Max-Age=86400") {
		t.Fatalf("passed cookie %q; want 24 hours", passed)
	}

	// The passed cookie lets the client through, without a new cookie, until it expires.
	if v = h.ask("192.0.2.50", "GET", cookiePair(passed), "", true); v["remediation"].String != "allow" || v["captcha_cookie"].String != "" {
		t.Fatalf("passed cookie: %+v; want allow and no new cookie", v)
	}
	// It never lifts a ban.
	if v = h.ask("198.51.100.9", "GET", cookiePair(passed), "", true); v["remediation"].String != "ban" {
		t.Fatalf("ban with a passed cookie: %+v; want ban", v)
	}
	// A client without a captcha gets the cookie cleared.
	if v = h.ask("203.0.113.5", "GET", cookiePair(passed), "", true); v["remediation"].String != "allow" || !strings.Contains(v["captcha_cookie"].String, "Max-Age=0") {
		t.Fatalf("clean client with a cookie: %+v; want allow and the cookie cleared", v)
	}
	if v = h.ask("203.0.113.5", "GET", "", "", true); v["captcha_cookie"].String != "" {
		t.Fatalf("clean client without a cookie: %+v; want no cookie", v)
	}
	h.now = h.now.Add(25 * time.Hour)
	if v = h.ask("192.0.2.50", "GET", cookiePair(passed), "", true); v["remediation"].String != "captcha" {
		t.Fatalf("expired passed cookie: %+v; want the captcha", v)
	}
	if st := h.d.statusSPOA(); st.CaptchaServed == 0 || st.CaptchaSolved != 1 {
		t.Fatalf("status served=%d solved=%d; want some served and one solved", st.CaptchaServed, st.CaptchaSolved)
	}
}

// The signing key is made once, mode 0600, and a second bouncer on the same node takes the first one's cookies.
func TestCaptchaSigningKeyIsNodeLocalAndKept(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "captcha.key")
	first := newCaptchaHarness(t, keyFile)
	info, err := os.Stat(keyFile)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() < 32 {
		t.Fatalf("key file: %v %v; want 0600 and at least 32 bytes", info, err)
	}
	pending := first.ask("192.0.2.50", "GET", "", "", true)["captcha_cookie"].String
	passed := first.ask("192.0.2.50", "POST", cookiePair(pending), "cf-turnstile-response=good", true)["captcha_cookie"].String

	second := newCaptchaHarness(t, keyFile)
	if v := second.ask("192.0.2.50", "GET", cookiePair(passed), "", true); v["remediation"].String != "allow" {
		t.Fatalf("second bouncer: %+v; want the first one's cookie taken", v)
	}
	other := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	if v := other.ask("192.0.2.50", "GET", cookiePair(passed), "", true); v["remediation"].String != "captcha" {
		t.Fatalf("another node: %+v; want its own key to refuse the cookie", v)
	}
}

// Without a site key or secret the captcha cannot be served: a captcha decision is answered ban.
func TestCaptchaWithoutKeysIsBan(t *testing.T) {
	for _, cfg := range []Config{
		{CaptchaProvider: "hcaptcha", CaptchaSecret: "s"},
		{CaptchaProvider: "recaptcha", CaptchaSiteKey: "k"},
		{CaptchaProvider: "nope", CaptchaSiteKey: "k", CaptchaSecret: "s"},
	} {
		cfg.SPOA, cfg.CaptchaKeyFile = true, filepath.Join(t.TempDir(), "captcha.key")
		if st := newSPOAState(&cfg, slog.New(slog.DiscardHandler)); st.captcha != nil {
			t.Errorf("%+v: captcha set up", cfg)
		}
	}
}
