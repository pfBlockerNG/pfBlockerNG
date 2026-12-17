package crowdsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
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
		{"400 is a failure", http.StatusBadRequest, "", failOpen, failClosed},
		{"401 (wrong or revoked key) is a failure", http.StatusUnauthorized, `{"message":"invalid api key"}`, failOpen, failClosed},
		{"404 is a failure", http.StatusNotFound, "", failOpen, failClosed},
		{"429 is a failure", http.StatusTooManyRequests, "", failOpen, failClosed},
		{"500 is a failure", http.StatusInternalServerError, "", failOpen, failClosed},
		{"502 is a failure", http.StatusBadGateway, "", failOpen, failClosed},
		{"503 is a failure", http.StatusServiceUnavailable, "", failOpen, failClosed},
		{"a 4xx carrying an action keeps it", http.StatusTooManyRequests, `{"action":"captcha"}`,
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
				acts, rem := st.fromAppSec(context.Background(), netip.MustParseAddr("203.0.113.5"), httpRequest{method: "GET", url: "/"})
				got := want{
					remediation: rem,
					origin:      actionMap(acts)["crowdsec.origin"].String,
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
