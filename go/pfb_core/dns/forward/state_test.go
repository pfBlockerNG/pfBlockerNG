package forward

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#4410): the state names each server, the transport it keeps, whether it is up or resting until when, and its last
// error with the transport that failed; Unbound mode shows the fallback chain, whether it serves, and the domain routes.
func TestTheStateShowsEachServersTransportHealthAndLastError(t *testing.T) {
	clock := newClock()
	f := newFakeTransports("dot")
	enc := Server{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}
	r := newRouter(t, Config{Unbound: true, Fallback: []Server{enc},
		Domains: []DomainRoute{{Domain: "corp.example", Servers: []Server{{Transport: UDP, Addr: netip.MustParseAddrPort("10.0.0.53:53")}}}}},
		clock, Seams{})
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client { return fakeClient{f, s.Transport} }
	ask := func() {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		r.fallback.exchange(ctx, query(t, "st.example.", dnsmessage.TypeA, false, false))
	}

	ask()
	st := r.State()
	if !st.Unbound || st.FallbackActive || len(st.Routes) != 2 || st.Routes[0].Route != "fallback" || st.Routes[1].Route != "domain:corp.example" {
		t.Fatalf("state %+v: want Unbound mode, the fallback not serving, the fallback chain then the domain route", st)
	}
	s := st.Routes[0].Servers[0]
	if s.Server != "auto://192.0.2.1#dns.test" || s.Transport != DoT || !s.Up || !s.DownUntil.IsZero() ||
		!strings.HasPrefix(s.LastError, "doh2: ") {
		t.Errorf("after DoT answered: %+v; want the server up on DoT, its last error DoH2's (the transport before)", s)
	}
	if d := st.Routes[1].Servers[0]; d.Server != "udp://10.0.0.53:53" || d.Transport != "" || !d.Up || d.LastError != "" {
		t.Errorf("a domain server never asked: %+v; want it up, with no transport kept and no error", d)
	}

	f.set()
	ask()
	ask()
	s = r.State().Routes[0].Servers[0]
	if s.Up || !s.DownUntil.Equal(time.Unix(0, clock.NowNano()).Add(downFor)) || s.Transport != "" || s.LastError != "dot: dot does not answer" {
		t.Errorf("after two failures: %+v; want it down for downFor from now, no transport kept, DoT's error last", s)
	}
}

// Scenario (#6528): in Unbound mode without fallback servers, the state names no fallback route, and its list of routes is empty, not null:
// null says that pfB-DNS serves nothing.
func TestTheStateHasNoFallbackRouteWithoutFallbackServers(t *testing.T) {
	got, err := json.Marshal(newRouter(t, Config{Unbound: true}, newClock(), Seams{}).State())
	if want := `{"unbound":true,"fallbackActive":false,"routes":[]}`; err != nil || string(got) != want {
		t.Errorf("state %s (%v), want %s", got, err, want)
	}
}
