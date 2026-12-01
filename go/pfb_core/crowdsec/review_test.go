package crowdsec

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakePfctlScript is a pfctl that answers every command with nothing, and the pf device beside it.
func fakePfctlScript(t *testing.T) (pfctlBin, device string) {
	t.Helper()
	dir := t.TempDir()
	pfctlBin, device = filepath.Join(dir, "pfctl"), filepath.Join(dir, "pf")
	if err := os.WriteFile(pfctlBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return pfctlBin, device
}

// A bouncer publishes a status as soon as it starts, before its first pull ends: Core reports it running at once, however
// slow the LAPI is.
func TestABouncerPublishesAStatusAsSoonAsItStarts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // a LAPI that takes the connection and never answers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pfctlBin, device := fakePfctlScript(t)
	b, err := start(Config{APIURL: "http://" + ln.Addr().String() + "/", APIKey: testKey}, &lockedWriter{w: &bytes.Buffer{}}, nil, pfctlBin, device)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	st := b.Status()
	if st == nil || st.Version != version || st.LastPull != 0 || st.Banned["ipv4"].Total != 0 {
		t.Fatalf("status right after the start = %+v; want one, with no pull yet", st)
	}
}

// A start that is refused says why in the bouncer's own log, which the Status subtab shows: Core has Refused write it, once per
// refusal. A Config it refuses is ErrConfig, which Core takes for the bouncer off.
func TestARefusedStartIsLogged(t *testing.T) {
	pfctlBin, _ := fakePfctlScript(t)
	_, err := start(Config{APIURL: "https://lapi.test/", APIKey: testKey}, &bytes.Buffer{}, nil, pfctlBin, filepath.Join(t.TempDir(), "no-pf"))
	if err == nil || errors.Is(err, ErrConfig) {
		t.Fatalf("start without the pf device = %v; want an error that is no ErrConfig", err)
	}
	out := &bytes.Buffer{}
	Refused(err, testKey, out, nil)
	if !strings.Contains(out.String(), "level=error msg=not started: ") || !strings.Contains(out.String(), "pf is not available") {
		t.Fatalf("log = %q; want the refusal and its reason", out.String())
	}
	echoed := &bytes.Buffer{}
	Refused(errors.New("the LAPI said: bad key "+testKey), testKey, echoed, nil)
	if strings.Contains(echoed.String(), testKey) || !strings.Contains(echoed.String(), "[redacted]") {
		t.Fatalf("log = %q; want the key redacted", echoed.String())
	}
	if _, err := start(Config{APIURL: "ftp://lapi.test/", APIKey: testKey}, &bytes.Buffer{}, nil, pfctlBin, ""); !errors.Is(err, ErrConfig) {
		t.Fatalf("start with an ftp:// URL = %v; want ErrConfig", err)
	}
}

// A LAPI request that panics is a failed pull: the bouncer, and Core's process with it, keep running.
func TestAPanickingRequestIsAFailedPull(t *testing.T) {
	h := newHarness(t)
	h.d.api = nil // pull dereferences it: a panic in the request's goroutine
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan string, 16)
	result := make(chan error, 1)
	go func() {
		h.d.run(ctx, make(chan time.Time), nil, nil, nil, func(e string) { events <- e })
		result <- nil
	}()
	if e := nextEvent(t, events, result); e != "pull" {
		t.Fatalf("event = %q; want the pull, failed", e)
	}
	if st := readStatus(t, h); st["lapi_errors"] != float64(1) || !strings.Contains(st["last_error"].(string), "panic") {
		t.Fatalf("status = %v; want the panic counted as a failed request", st)
	}
	stopRun(t, cancel, result)
}

// The usage window starts from what the rules' counters hold when the bouncer starts: a restart does not report the drops
// since the last filter reload again.
func TestAStartedBouncerCountsOnlyTheDropsAfterItsStart(t *testing.T) {
	h := newHarness(t)
	h.pf.rules = "block drop in quick inet from <crowdsec_v4> to any label \"CrowdSec IPv4\"\n" +
		"  [ Evaluations: 9 Packets: 7 Bytes: 420 States: 0 ]\n"
	ctx := context.Background()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.d.readCounters(ctx)
	if w := h.d.window[0]; w.Packets != 0 || w.Bytes != 0 {
		t.Fatalf("window after the start = %+v; want nothing counted yet", w)
	}
}
