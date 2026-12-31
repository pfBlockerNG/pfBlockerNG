package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// A request without the caller's credential is no root's: a server that serves the handler without ConnContext admits nobody.
func TestSimulateFirewallRefusesARequestWithoutACaller(t *testing.T) {
	s := &supervisor{logf: t.Logf, simulate: func(context.Context, fwsim.Packet, map[string]bool) (fwsim.Result, error) { return fwsim.Result{}, nil }}
	w := httptest.NewRecorder()
	s.proxy().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/SimulateFirewall", strings.NewReader(`{}`)))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("got %d %s, want 401", w.Code, w.Body)
	}
}

// An empty body is a missing packet, which the answer says.
func TestSimulateFirewallSaysAnEmptyBodyHasNoPacket(t *testing.T) {
	s := &supervisor{logf: t.Logf}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/v1/SimulateFirewall", strings.NewReader(""))
	s.proxy().ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{uid: 0})))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "no packet") {
		t.Errorf("got %d %s, want 400 saying there is no packet", w.Code, w.Body)
	}
}
