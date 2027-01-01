package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfread"
)

// Scenario (#5138): SimulateFirewall is the Outpost's own read-only method. It is answered from what pf has loaded, without Core,
// which is down here.
func TestSimulateFirewallIsAnsweredByTheOutpost(t *testing.T) {
	want := fwsim.Result{Verdict: fwsim.Blocked, Steps: []fwsim.Step{{Point: fwsim.Ingress, Kind: fwsim.StepFilter, Rule: "filter/7"}}}
	var got fwsim.Packet
	var supposed map[string]bool
	fail := error(nil)
	s := &supervisor{logf: t.Logf, simulate: func(_ context.Context, p fwsim.Packet, tables map[string]bool) (fwsim.Result, error) {
		got, supposed = p, tables
		return want, fail
	}}
	call := func(body string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1/SimulateFirewall", strings.NewReader(body))
		s.proxy().ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{uid: 0}))) // root
		return w.Code, w.Body.String()
	}

	status, body := call(`{"In":"igb1","Proto":6,"Src":{"Addr":"192.168.1.5"},"Dst":{"Addr":"203.0.113.9","Port":{"First":443,"Last":443}},"Tables":{"pfB_Ads_v4":false}}`)
	var res fwsim.Result
	if err := json.Unmarshal([]byte(body), &res); err != nil || status != 200 || !reflect.DeepEqual(res, want) {
		t.Errorf("got %d %s, want 200 with the simulation's result", status, body)
	}
	if p := (fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.168.1.5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("203.0.113.9"), Port: fwsim.Ports{First: 443, Last: 443}}}); !reflect.DeepEqual(got, p) {
		t.Errorf("simulated %+v, want %+v", got, p)
	}
	if !reflect.DeepEqual(supposed, map[string]bool{"pfB_Ads_v4": false}) {
		t.Errorf("supposed %v of the tables, want that pfB_Ads_v4 does not have the destination", supposed)
	}

	for _, bad := range []string{`{`, `{"Proto":"tcp"}`, `{"Nope":1}`, `{"Tables":["pfB_Ads_v4"]}`, `{} {}`} {
		if status, body := call(bad); status != 400 || !strings.Contains(body, `"code":"invalid_argument"`) {
			t.Errorf("%s: got %d %s, want 400 invalid_argument", bad, status, body)
		}
	}

	fail = fmt.Errorf("%w: pf's rules of kind 0: permission denied", pfread.ErrUnavailable)
	if status, body := call(`{}`); status != 503 || !strings.Contains(body, `"code":"unavailable"`) || !strings.Contains(body, "permission denied") {
		t.Errorf("got %d %s, want 503 unavailable with pf's error", status, body)
	}
	fail = errors.New("fwsim: a packet has a protocol") // the simulator refuses the packet
	if status, body := call(`{}`); status != 400 || !strings.Contains(body, `"code":"invalid_argument"`) || !strings.Contains(body, "has a protocol") {
		t.Errorf("got %d %s, want 400 invalid_argument with the simulator's error", status, body)
	}
}
