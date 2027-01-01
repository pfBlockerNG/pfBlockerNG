package crowdsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// TestAppSecStatusWithoutVerdictIsFailure pins how each AppSec HTTP status is read, as CrowdSec's own SPOA bouncer
// reads it: 200 allows, 403 bans, and any other status without an action is an AppSec failure (#4791), counted in
// appsec_errors and given the configured failure action. An answer that carries an action keeps it.
func TestAppSecStatusWithoutVerdictIsFailure(t *testing.T) {
	type want struct {
		remediation, origin string
		blocked             bool
		errors              uint64
	}
	allow := want{remediation: "bypass"}
	ban := want{remediation: "ban", origin: "appsec", blocked: true}
	failOpen := want{remediation: "bypass", errors: 1}
	failClosed := want{remediation: "ban", origin: "appsec-error", blocked: true, errors: 1}

	cases := []struct {
		name        string
		status      int
		body        string
		passthrough want
		deny        want
	}{
		{"200 allows", http.StatusOK, "", allow, allow},
		{"403 bans", http.StatusForbidden, "", ban, ban},
		{"204 is a failure", http.StatusNoContent, "", failOpen, failClosed},
		{"302 without a Location is a failure", http.StatusFound, "", failOpen, failClosed},
		{"400 is a failure", http.StatusBadRequest, "", failOpen, failClosed},
		{"401 (wrong or revoked key) is a failure", http.StatusUnauthorized, `{"message":"invalid api key"}`, failOpen, failClosed},
		{"404 is a failure", http.StatusNotFound, "", failOpen, failClosed},
		{"429 is a failure", http.StatusTooManyRequests, "", failOpen, failClosed},
		{"500 is a failure", http.StatusInternalServerError, "", failOpen, failClosed},
		{"502 is a failure", http.StatusBadGateway, "", failOpen, failClosed},
		{"503 is a failure", http.StatusServiceUnavailable, "", failOpen, failClosed},
		{"a 5xx carrying an action is still a failure", http.StatusInternalServerError, `{"action":"ban"}`, failOpen, failClosed},
		{"a 2xx other than 200 carrying allow is still a failure", http.StatusAccepted, `{"action":"allow"}`, failOpen, failClosed},
		{"a 4xx carrying an action keeps it", http.StatusTooManyRequests, `{"action":"captcha"}`,
			want{remediation: "captcha", origin: "appsec", blocked: true}, want{remediation: "captcha", origin: "appsec", blocked: true}},
		{"a 4xx carrying allow allows", http.StatusTooManyRequests, `{"action":"allow"}`, allow, allow},
		{"a 403 carrying allow still bans", http.StatusForbidden, `{"action":"allow"}`, ban, ban},
		{"a 403 carrying an action keeps it", http.StatusForbidden, `{"action":"captcha"}`,
			want{remediation: "captcha", origin: "appsec", blocked: true}, want{remediation: "captcha", origin: "appsec", blocked: true}},
	}
	for _, tc := range cases {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		for _, mode := range []string{"passthrough", "deny"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				exp := tc.passthrough
				if mode == "deny" {
					exp = tc.deny
				}
				st := newSPOAState(&Config{
					APIKey: "appsec-key", SPOA: true, AppSecURL: ts.URL,
					appSecTimeout: 5 * time.Second, AppSecFailureAction: mode,
				}, nil)
				acts, _ := st.check(context.Background(), netip.MustParseAddr("203.0.113.5"), spoa.Message{Name: "pfb-check", Args: []spoa.KV{
					{Key: "method", Value: spoa.StringValue("GET")},
					{Key: "url", Value: spoa.StringValue("/")},
				}}, false, false)
				vars := actionMap(acts)
				got := want{
					remediation: vars["crowdsec.remediation"].String,
					origin:      vars["crowdsec.origin"].String,
					blocked:     st.appsecBlocked.Load() == 1,
					errors:      st.appsecErrors.Load(),
				}
				if got != exp {
					t.Fatalf("HTTP %d %q with failure action %s: got %+v, want %+v", tc.status, tc.body, mode, got, exp)
				}
			})
		}
		ts.Close()
	}
}

// TestAppSecFailureNamesTheStatus pins that the logged AppSec failure names the status number, which a status
// without a standard text (a proxy's 499) would otherwise lose.
func TestAppSecFailureNamesTheStatus(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(499) }))
	defer ts.Close()
	c := newAppSecClient(ts.URL, "appsec-key", 5*time.Second, "passthrough", nil)
	_, err := c.evaluate(context.Background(), netip.MustParseAddr("203.0.113.5"), httpRequest{method: "GET", url: "/"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 499") {
		t.Fatalf("AppSec 499: got error %v, want one naming HTTP 499", err)
	}
}
