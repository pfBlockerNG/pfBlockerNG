package crowdsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// TestAppSecRedirectIsAFailureAndIsNotFollowed pins that a redirect from the AppSec URL is an AppSec failure (#4814): its target gets
// no request, so never the bouncer key, and cannot allow the request with its 200; the configured failure action applies instead.
func TestAppSecRedirectIsAFailureAndIsNotFollowed(t *testing.T) {
	for mode, want := range map[string]string{"passthrough": "allow", "deny": "ban"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			var key atomic.Value
			target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				key.Store(r.Header.Get("X-Crowdsec-Appsec-Api-Key"))
			}))
			defer target.Close()
			appSec := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
			defer appSec.Close()

			st := newSPOAState(&Config{
				APIKey: "appsec-key", SPOA: true, AppSecURL: appSec.URL,
				appSecTimeout: 5 * time.Second, AppSecFailureAction: mode,
			}, nil)
			acts, _ := st.check(context.Background(), netip.MustParseAddr("203.0.113.5"), spoa.Message{Name: "pfb-check", Args: []spoa.KV{
				{Key: "method", Value: spoa.StringValue("GET")},
				{Key: "url", Value: spoa.StringValue("/")},
			}}, false, false)

			if hits.Load() != 0 {
				t.Errorf("the redirect's target got %d requests, with the key %q; want none", hits.Load(), key.Load())
			}
			if got := st.appsecErrors.Load(); got != 1 {
				t.Errorf("appsec_errors %d; want 1", got)
			}
			if got := actionMap(acts)["remediation"].String; got != want {
				t.Errorf("failure action %s: remediation %q; want %q", mode, got, want)
			}
		})
	}
}

// A redirect's own body is no verdict either (#4814): the failure action applies whatever action it names.
func TestAppSecRedirectBodyIsNoVerdict(t *testing.T) {
	for action, mode := range map[string]string{"allow": "deny", "ban": "passthrough"} {
		t.Run(action, func(t *testing.T) {
			appSec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "http://127.0.0.1:1/")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte(`{"action":"` + action + `"}`))
			}))
			defer appSec.Close()
			c := newAppSecClient(appSec.URL, "appsec-key", 5*time.Second, mode, nil)
			dec, err := c.evaluate(context.Background(), netip.MustParseAddr("203.0.113.5"), httpRequest{method: "GET", url: "/"})
			if want := map[string]string{"deny": "ban", "passthrough": "bypass"}[mode]; err == nil || dec.Remediation != want {
				t.Errorf("a 302 naming %q, failure action %s: remediation %q, error %v; want %q and an error", action, mode, dec.Remediation, err, want)
			}
		})
	}
}
