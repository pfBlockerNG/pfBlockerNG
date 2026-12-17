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
			}}, false)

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
