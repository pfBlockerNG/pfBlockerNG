package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfread"
)

// Scenario (#5138): SimulateFirewall serves root alone, with POST and one packet, as Core serves its methods; a ruleset that the
// simulator refuses is the reader's fault, not the caller's.
func TestSimulateFirewallServesRootWithOnePacket(t *testing.T) {
	ran := 0
	fail := error(nil)
	s := &supervisor{logf: t.Logf, simulate: func(context.Context, fwsim.Packet, map[string]bool) (fwsim.Result, error) {
		ran++
		return fwsim.Result{}, fail
	}}
	call := func(method string, uid uint32, body string) (int, string) {
		r := httptest.NewRequest(method, "/v1/SimulateFirewall", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{uid: uid}))
		w := httptest.NewRecorder()
		s.proxy().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct {
		method string
		uid    uint32
		body   string
		status int
		code   string
	}{
		{http.MethodPost, 1000, `{}`, 401, "unauthenticated"},
		{http.MethodGet, 0, `{}`, 405, "method_not_allowed"},
		{http.MethodPost, 0, `{}]`, 400, "invalid_argument"},
		{http.MethodPost, 0, `{}}`, 400, "invalid_argument"},
		{http.MethodPost, 0, `{}` + strings.Repeat(" ", 1<<16), 400, "invalid_argument"},
	} {
		if status, body := call(c.method, c.uid, c.body); status != c.status || !strings.Contains(body, `"code":"`+c.code+`"`) {
			t.Errorf("%s as %d with %.10q: got %d %s, want %d %s", c.method, c.uid, c.body, status, body, c.status, c.code)
		}
	}
	if ran != 0 {
		t.Errorf("ran %d simulations, want none", ran)
	}
	fail = fmt.Errorf("%w: fwsim: a range of ports", pfread.ErrInternal)
	if status, body := call(http.MethodPost, 0, `{}`); status != 500 || !strings.Contains(body, `"code":"internal"`) {
		t.Errorf("got %d %s, want 500 internal", status, body)
	}
}
