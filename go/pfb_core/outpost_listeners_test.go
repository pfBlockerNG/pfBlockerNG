package main

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// spoaAnswers is whether an SPOA agent answers HAProxy's hello on addr.
func spoaAnswers(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	hello, _ := spoa.EncodeKVList([]spoa.KV{
		{Key: "supported-versions", Value: spoa.StringValue("2.0")},
		{Key: "max-frame-size", Value: spoa.Uint32Value(16384)},
		{Key: "capabilities", Value: spoa.StringValue("pipelining")},
		{Key: "healthcheck", Value: spoa.BoolValue(true)},
	})
	if spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeHaproxyHello, Flags: spoa.FrameFlagFin, Payload: hello}) != nil {
		return false
	}
	f, err := spoa.ReadFrame(c, 16384)
	return err == nil && f.Type == spoa.FrameTypeAgentHello
}

func spoaListen(t *testing.T, c *runningCore) string {
	t.Helper()
	st := c.post("GetSPOAStatus", `{}`)
	var got spoaStatusResp
	if st.status != http.StatusOK || json.Unmarshal(st.body, &got) != nil {
		t.Fatalf("GetSPOAStatus = %d %s", st.status, st.body)
	}
	return got.Listen
}

// Scenario (#4303): Core serves SPOA on the socket the Outpost binds and hands over, and a new SPOA address is served once the
// settings changed, without a restart: the old address no longer answers.
func TestCoreServesSPOAOnTheOutpostsSocketAndFollowsANewAddressWithoutARestart(t *testing.T) {
	first, second := "127.0.0.1:"+strconv.Itoa(freeport.Get(t)), "127.0.0.1:"+strconv.Itoa(freeport.Get(t))
	o := &fakeOutpost{t: t, spoa: first}
	c := startCore(t, scratchDir(t), "--jobs-fd", o.jobs())
	waitFor(t, func() bool { return spoaListen(t, c) == first })
	if !spoaAnswers(first) {
		t.Fatalf("no SPOA agent answers on %s; Core's log:\n%s", first, c.stderr.String())
	}

	o.setSPOA(second, "")
	if r := c.post("SettingsChanged", `{}`); r.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", r.status, r.body)
	}
	waitFor(t, func() bool { return spoaListen(t, c) == second })
	if !spoaAnswers(second) {
		t.Fatalf("no SPOA agent answers on the new address %s; Core's log:\n%s", second, c.stderr.String())
	}
	if spoaAnswers(first) {
		t.Errorf("the old address %s still answers", first)
	}
	if strings.Count(c.stderr.String(), "serving API v1") != 1 {
		t.Errorf("Core restarted; its log:\n%s", c.stderr.String())
	}
}

// A SPOA address the Outpost cannot bind costs HAProxy its checks, never Core: Core logs why, keeps serving its API, and its
// status names no listener, so the metrics show the source down.
func TestASPOAAddressTheOutpostRefusesLeavesCoreServingWithNoListener(t *testing.T) {
	o := &fakeOutpost{t: t, spoa: "127.0.0.1:1", spoaRefusal: "address already in use"}
	c := startCore(t, scratchDir(t), "--jobs-fd", o.jobs())
	waitFor(t, func() bool {
		return strings.Contains(c.stderr.String(), "cannot listen for SPOA on 127.0.0.1:1: address already in use")
	})
	if got := spoaListen(t, c); got != "" {
		t.Errorf("GetSPOAStatus names %q, want no listener", got)
	}
}
