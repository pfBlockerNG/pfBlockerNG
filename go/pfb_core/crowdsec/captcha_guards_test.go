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
	}}, false, false)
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
			{Key: "headers", Value: spoa.BinaryValue([]byte("Host: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"))},
			{Key: "body", Value: spoa.BinaryValue([]byte("cf-turnstile-response=good"))},
		}}, false, false)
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

	passed := h.ask("203.0.113.7", "POST", "", "cf-turnstile-response=good", true)["captcha_cookie"].String
	before := hits.Load()
	if v := h.ask("203.0.113.7", "GET", cookiePair(passed), "", true); v["remediation"].String != "allow" || hits.Load()-before != 1 {
		t.Errorf("through AppSec's captcha: remediation %q, AppSec asked %d times; want allow after one ask", v["remediation"].String, hits.Load()-before)
	}
}

// The answer to a captcha goes to the provider, not to AppSec, whichever answer AppSec would give the POST: it never reaches the
// application either way, as it is redirected or shown the captcha again.
func TestTheAnswerToAppSecsCaptchaGoesToTheProvider(t *testing.T) {
	for _, post := range []string{"bypass", "ban"} {
		var hits atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"action":"captcha","http_status":403}`))
				return
			}
			if post == "ban" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"action":"ban","http_status":403}`))
			}
		}))
		h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
		h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 500*time.Millisecond, "passthrough", slog.New(slog.DiscardHandler))

		if v := h.ask("203.0.113.7", "GET", "", "", true); v["remediation"].String != "captcha" {
			t.Fatalf("AppSec %s: GET %+v; want the captcha", post, v)
		}
		before, verified := hits.Load(), h.verified.Load()
		v := h.ask("203.0.113.7", "POST", "", "pfb_captcha_page=1&cf-turnstile-response=good", true)
		if v["remediation"].String != "allow" || v["redirect"].String == "" || h.verified.Load() != verified+1 || hits.Load() != before {
			t.Errorf("AppSec %s for the answer: %+v, provider asked %d, AppSec asked %d; want the provider's allow and redirect, AppSec not asked",
				post, v, h.verified.Load()-verified, hits.Load()-before)
		}
		ts.Close()
	}
}

// When AppSec decides a request past a LAPI captcha, CrowdSec's variables are AppSec's alone, not mixed with the captcha's.
func TestAppSecPastACaptchaReplacesTheCaptchasVariables(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"ban","http_status":403}`))
	}))
	defer ts.Close()
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	_ = h.d.finishPull(context.Background(), false, &streamResponse{New: []decision{
		{ID: 3, Origin: "crowdsec", Type: "captcha", Scope: "ip", Value: "192.0.2.60", Scenario: "crowdsecurity/http-probing"},
	}}, nil)
	h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 500*time.Millisecond, "passthrough", slog.New(slog.DiscardHandler))

	passed := h.ask("192.0.2.60", "POST", "", "cf-turnstile-response=good", true)["captcha_cookie"].String
	acts, _ := h.d.spoa.check(context.Background(), netip.MustParseAddr("192.0.2.60"), spoa.Message{Name: "pfb-check", Args: []spoa.KV{
		{Key: "method", Value: spoa.StringValue("GET")},
		{Key: "url", Value: spoa.StringValue("/")},
		{Key: "headers", Value: spoa.BinaryValue([]byte("Host: example.com\r\nCookie: " + cookiePair(passed) + "\r\n\r\n"))},
	}}, false, false)
	var scenarios []string
	for _, a := range acts {
		if a.Name == "crowdsec.scenario" {
			scenarios = append(scenarios, a.Value.String)
		}
	}
	if m := actionMap(acts); m["remediation"].String != "ban" || len(scenarios) != 0 {
		t.Errorf("AppSec ban past the captcha: remediation %q, scenarios %q; want ban and no captcha scenario", m["remediation"].String, scenarios)
	}
}

// Only the captcha page's own form, from a client without a valid cookie, skips AppSec: an application's form that posts the same
// provider's field, and any request of a client through its captcha, still go to AppSec.
func TestOnlyTheCaptchaPagesAnswerSkipsAppSec(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"ban","http_status":403}`))
	}))
	defer ts.Close()
	h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
	passed := h.ask("192.0.2.50", "POST", "", "cf-turnstile-response=good", true)["captcha_cookie"].String
	h.d.spoa.appSec = newAppSecClient(ts.URL, "k", 500*time.Millisecond, "passthrough", slog.New(slog.DiscardHandler))

	for name, c := range map[string]struct{ cookie, body string }{
		"an application's form with the provider's field": {"", "user=a&cf-turnstile-response=good"},
		"the page's form with a passed cookie":            {cookiePair(passed), "pfb_captcha_page=1&cf-turnstile-response=x"},
	} {
		before, verified := hits.Load(), h.verified.Load()
		v := h.ask("203.0.113.7", "POST", c.cookie, c.body, true)
		if v["remediation"].String != "ban" || hits.Load() != before+1 || h.verified.Load() != verified {
			t.Errorf("%s: %+v, AppSec asked %d, provider asked %d; want AppSec's ban after one ask and no provider ask",
				name, v, hits.Load()-before, h.verified.Load()-verified)
		}
	}
}

// A provider that cannot be reached, answers other than 200 or answers no JSON verifies nothing: the captcha is served again (#4767).
func TestAProviderFailureNeverPassesTheCaptcha(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"not 200": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"success":true}`))
		},
		"bad JSON":    func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"success":true`)) },
		"unreachable": nil,
	} {
		h := newCaptchaHarness(t, filepath.Join(t.TempDir(), "captcha.key"))
		if handler == nil {
			h.d.spoa.captcha.verifyURL = "http://127.0.0.1:1/verify"
		} else {
			ts := httptest.NewServer(handler)
			h.d.spoa.captcha.verifyURL = ts.URL
			defer ts.Close()
		}
		v := h.ask("192.0.2.50", "POST", "", "pfb_captcha_page=1&cf-turnstile-response=good", true)
		if v["remediation"].String != "captcha" || v["captcha_cookie"].String != "" || v["redirect"].String != "" {
			t.Errorf("provider %s: %+v; want the captcha again, no cookie and no redirect", name, v)
		}
	}
}
