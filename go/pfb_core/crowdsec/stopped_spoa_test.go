package crowdsec

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// Core's SPOA asks a bouncer that Stop or a panic stopped while the next one is started (#4805): its decisions, its AppSec and its
// captcha answer as before the stop, during it too, and its published status stays as it was.
func TestAStoppedBouncerStillAnswersTheSPOA(t *testing.T) {
	for _, panics := range []bool{false, true} {
		t.Run(map[bool]string{false: "stopped", true: "panicked"}[panics], func(t *testing.T) {
			appSec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"action":"ban","http_status":403}`)
			}))
			t.Cleanup(appSec.Close)
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"success":true}`)
			}))
			t.Cleanup(provider.Close)
			tables := newFakeTables()
			b, err := start(Config{APIURL: newStubLAPI(t, ok(handoverBody)).srv.URL + "/", APIKey: testKey, SPOA: true, AppSecURL: appSec.URL, AppSecTimeout: "30s",
				CaptchaProvider: "turnstile", CaptchaSiteKey: "site", CaptchaSecret: "secret", CaptchaKeyFile: filepath.Join(t.TempDir(), "captcha.key")},
				textPort(io.Discard), new(slog.LevelVar), tables, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Stop)
			b.d.spoa.captcha.verifyURL = provider.URL
			for deadline := time.Now().Add(time.Minute); b.Status().LastPull == 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("STUCK/ENVIRONMENT: no pull within a minute")
				}
			}

			request := func(method, body string) spoa.Message {
				return spoa.Message{Name: "pfb-check", Args: []spoa.KV{
					{Key: "method", Value: spoa.StringValue(method)},
					{Key: "url", Value: spoa.StringValue("/")},
					{Key: "headers", Value: spoa.BinaryValue([]byte("Host: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"))},
					{Key: "body", Value: spoa.BinaryValue([]byte(body))},
				}}
			}
			check := func(when string) {
				for _, tc := range []struct {
					what, ip string
					msg      spoa.Message
					want     string
				}{
					{"a banned client", "198.51.100.10", request("GET", ""), "ban"},
					{"a client under a captcha", "192.0.2.50", request("GET", ""), "captcha"},
					{"a solved captcha", "192.0.2.50", request("POST", "cf-turnstile-response=good"), "allow"},
					{"a client AppSec bans", "203.0.113.5", request("GET", ""), "ban"},
				} {
					acts, _ := b.CheckSPOA(context.Background(), netip.MustParseAddr(tc.ip), tc.msg, false, false)
					if got := actionMap(acts)["remediation"].String; got != tc.want {
						t.Errorf("%s, %s: remediation %q; want %q", when, tc.what, got, tc.want)
					}
				}
			}

			var during sync.WaitGroup
			for range 4 {
				during.Go(func() {
					for range 10 {
						check("during the stop")
					}
				})
			}
			if panics {
				tables.mu.Lock()
				tables.failOn = func(tablesCall) error { panic("boom") }
				tables.mu.Unlock() // the next pull's table calls panic
				select {
				case <-b.Done():
				case <-time.After(time.Minute):
					t.Fatal("STUCK/ENVIRONMENT: the bouncer did not stop on its panic within a minute")
				}
			}
			b.Stop()
			during.Wait()
			published := b.Status()
			check("after the stop")
			if b.Status() != published {
				t.Error("the stopped bouncer published a status")
			}
		})
	}
}
