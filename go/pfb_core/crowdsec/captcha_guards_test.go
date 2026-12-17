package crowdsec

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// Only a posted form carries a captcha answer: the same text in another body asks the provider nothing (#4767).
func TestACaptchaAnswerIsReadOnlyFromAPostedForm(t *testing.T) {
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	acts, _ := h.d.spoa.check(context.Background(), netip.MustParseAddr("192.0.2.50"), spoa.Message{Name: "pfb-check-body", Args: []spoa.KV{
		{Key: "method", Value: spoa.StringValue("POST")},
		{Key: "url", Value: spoa.StringValue("/")},
		{Key: "headers", Value: spoa.BinaryValue([]byte("Host: example.com\r\nContent-Type: application/json\r\n\r\n"))},
		{Key: "body", Value: spoa.BinaryValue([]byte("cf-turnstile-response=good"))},
	}}, false)
	if v := actionMap(acts); v["remediation"].String != "captcha" || h.verified.Load() != 0 {
		t.Errorf("answer in a JSON body: remediation %q, provider asked %d times; want the captcha and no ask", v["remediation"].String, h.verified.Load())
	}
}

// A key file too short to sign with is replaced by a new key of full size.
func TestATooShortSigningKeyIsReplaced(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "captcha.key")
	short := []byte("short")
	if err := os.WriteFile(keyFile, short, 0o600); err != nil {
		t.Fatal(err)
	}
	newCaptchaHarness(t, keyFile)
	key, err := os.ReadFile(keyFile)
	if err != nil || len(key) != captchaKeySize || bytes.Equal(key, short) {
		t.Errorf("key file after start: %d bytes, %v; want a new %d-byte key", len(key), err, captchaKeySize)
	}
}

// AppSec's captcha runs the captcha flow, as a LAPI captcha decision does.
func TestAnAppSecCaptchaServesTheCaptcha(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"captcha","http_status":403}`))
	}))
	defer ts.Close()
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 500*time.Millisecond, "passthrough", slog.New(slog.DiscardHandler))

	if v := h.ask("203.0.113.7", "GET", "", "", true); v["remediation"].String != "captcha" || v["captcha_site_key"].String != "the-site-key" {
		t.Errorf("AppSec captcha: %+v; want the captcha page's variables", v)
	}
}

// A solved captcha sends the client back to its path on the same site, never to another host (#4767).
func TestASolvedCaptchaRedirectsOnlyWithinTheSite(t *testing.T) {
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	pending := cookiePair(h.ask("192.0.2.50", "GET", "", "", true)["captcha_cookie"].String)
	for url, want := range map[string]string{
		"/login?next=1":              "/login?next=1",
		"https://example.com/a?b=1":  "/a?b=1",
		"//evil.example/login":       "/",
		"/\\evil.example/login":      "/",
		"https://evil.example//x.io": "/",
	} {
		acts, _ := h.d.spoa.check(context.Background(), netip.MustParseAddr("192.0.2.50"), spoa.Message{Name: "pfb-check-body", Args: []spoa.KV{
			{Key: "method", Value: spoa.StringValue("POST")},
			{Key: "url", Value: spoa.StringValue(url)},
			{Key: "headers", Value: spoa.BinaryValue([]byte("Host: example.com\r\nCookie: " + pending + "\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"))},
			{Key: "body", Value: spoa.BinaryValue([]byte("cf-turnstile-response=good"))},
		}}, false)
		if got := actionMap(acts)["redirect"].String; got != want {
			t.Errorf("solved at %q: redirect %q; want %q", url, got, want)
		}
	}
}

// A site key the captcha page cannot hold as an attribute turns the captcha off: a captcha decision is answered ban.
func TestASiteKeyThePageCannotHoldTurnsTheCaptchaOff(t *testing.T) {
	for _, key := range []string{`"><img/src=x>`, "a b", "100%"} {
		cfg := Config{SPOA: true, CaptchaProvider: "turnstile", CaptchaSiteKey: key, CaptchaSecret: "s", CaptchaKeyFile: filepath.Join(t.TempDir(), "k")}
		if st := newSPOAState(&cfg, slog.New(slog.DiscardHandler)); st.captcha != nil {
			t.Errorf("site key %q: captcha set up", key)
		}
	}
}

// A client through AppSec's own captcha is asked of AppSec once per request, not again after its cookie lets it through.
func TestAClientThroughAppSecsCaptchaIsAskedOfAppSecOnce(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"captcha","http_status":403}`))
	}))
	defer ts.Close()
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 500*time.Millisecond, "passthrough", slog.New(slog.DiscardHandler))

	pending := h.ask("203.0.113.7", "GET", "", "", true)["captcha_cookie"].String
	passed := h.ask("203.0.113.7", "POST", cookiePair(pending), "cf-turnstile-response=good", true)["captcha_cookie"].String
	before := hits.Load()
	if v := h.ask("203.0.113.7", "GET", cookiePair(passed), "", true); v["remediation"].String != "allow" || hits.Load()-before != 1 {
		t.Errorf("through AppSec's captcha: remediation %q, AppSec asked %d times; want allow after one ask", v["remediation"].String, hits.Load()-before)
	}
}
