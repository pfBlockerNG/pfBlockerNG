package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// crashingCore writes a Core program that records each start in dir/starts and exits 3, except its start number hold, which
// runs until TERM (0: none does). A DNS-only start is recorded in dir/dnsonly, with its arguments, and runs until TERM.
func crashingCore(t *testing.T, dir string, hold int) string {
	t.Helper()
	path := filepath.Join(dir, "core.sh")
	script := "#!/bin/sh\ncase \" $* \" in *' --dns-only '*) echo \"$*\" >> " + filepath.Join(dir, "dnsonly") + "; exec sleep 600;; esac\necho start >> " + filepath.Join(dir, "starts") + "\n" +
		"[ \"$(wc -l < " + filepath.Join(dir, "starts") + ")\" -eq " + strconv.Itoa(hold) + " ] && exec sleep 600\nexit 3\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func starts(dir string) int {
	b, _ := os.ReadFile(filepath.Join(dir, "starts"))
	return strings.Count(string(b), "start\n")
}

func (p *fakePlatform) noticesFiled() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.notices)
}

// runSupervisor runs s until the returned stop, which waits for it; a test that fails before its stop still stops it.
func runSupervisor(t *testing.T, s *supervisor) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(watchdog):
			t.Error("STUCK: the supervisor did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func shortRestarts(t *testing.T) {
	t.Helper()
	was := restartDelay
	restartDelay = time.Millisecond
	t.Cleanup(func() { restartDelay = was })
}

// dnsOnlyStarts are the arguments of each DNS-only start of crashingCore's Core.
func dnsOnlyStarts(dir string) []string {
	b, _ := os.ReadFile(filepath.Join(dir, "dnsonly"))
	return slices.Collect(strings.Lines(string(b)))
}

// Scenario (#4986): once Core spent its crash budget, the Outpost runs the same program for pfB-DNS alone, with the arguments Core
// always gets. A DNS-only Core that exits is started again, however often, and the notice says it when it spends a budget of its own.
func TestSafeModeRunsCoreForDNSOnlyAndStartsItAgainHoweverOftenItExits(t *testing.T) {
	shortRestarts(t)
	dir := t.TempDir()
	l := newTestListeners(t, &fakePlatform{mode: "unbound", port: freePort(t)})
	runSupervisor(t, &supervisor{core: crashingCore(t, dir, 0), args: []string{"--state-dir", "x"}, pidfile: filepath.Join(dir, "core.pid"), logf: t.Logf, listeners: l})

	waitFor(t, func() bool { return len(dnsOnlyStarts(dir)) == 1 })
	if got := dnsOnlyStarts(dir)[0]; got != "--link-fd 3 --jobs-fd 4 --dns-only --state-dir x\n" {
		t.Errorf("the DNS-only Core's arguments are %q", got)
	}
	if n := starts(dir); n != 5 {
		t.Errorf("Core started %d times with every part, want 5: the budget", n)
	}
}

func TestADNSOnlyCoreThatKeepsExitingIsStartedAgainAndTheNoticeSaysSo(t *testing.T) {
	shortRestarts(t)
	dir := t.TempDir()
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	core := filepath.Join(dir, "core.sh")
	if err := os.WriteFile(core, []byte("#!/bin/sh\ncase \" $* \" in *' --dns-only '*) echo x >> "+dir+"/dnsonly; exit 4;; esac\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runSupervisor(t, &supervisor{core: core, pidfile: filepath.Join(dir, "core.pid"), logf: t.Logf, listeners: newTestListeners(t, p)})

	waitFor(t, func() bool { return len(dnsOnlyStarts(dir)) > 2*crashBudget })
	waitFor(t, func() bool { return len(p.noticesFiled()) >= 2 })
	got := p.noticesFiled()
	if len(got) != 2 || !strings.Contains(got[0], "exit status 3") || !strings.Contains(got[1], "exit status 4") || !strings.Contains(got[1], "DNS may not answer") {
		t.Errorf("notices %q, want safe mode's, then one that DNS may not answer, naming the DNS-only Core's exit", got)
	}
}

// Scenario: in safe mode Core still reads its settings, has its DNS sockets bound and opens the pinholes of its replies (#5744); every other job is refused and runs nothing,
// and the SPOA socket is closed, so HAProxy is refused at once.
func TestSafeModeServesOnlyTheJobsDNSNeeds(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": "#!/bin/sh\necho settings\n", "pfb_core_update.sh": "#!/bin/sh\necho x > \"$0.ran\"\n"})
	mine, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	p := &fakePlatform{mode: "unbound", port: freePort(t), spoa: fmt.Sprintf("127.0.0.1:%d", freePort(t))}
	l := newTestListeners(t, p)
	go serveJobs(mine, dir, localFeeds{}, l, nil, t.Logf)
	if got := askHeld(t, l, link.Listeners); len(got) != 1 || !strings.HasPrefix(got[0], "spoa ") {
		t.Fatalf("before safe mode: %v, want the SPOA socket", got)
	}

	l.safeMode()

	if got := askHeld(t, l, link.Listeners); len(got) != 0 {
		t.Errorf("in safe mode: %v, want no SPOA socket", got)
	}
	if got := askHeld(t, l, link.ListenersUp); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "spoa ") }) {
		t.Errorf("in safe mode with pfB-DNS serving: %v, want its plain DNS sockets alone", got)
	}
	c, err := net.FileConn(core)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctrl, _ := startOn(t, c.(*net.UnixConn), link.Job{Name: "settings"})
	if o := outcome(t, ctrl); o != (link.Outcome{}) {
		t.Errorf("settings: %+v, want it run", o)
	}
	tables, anchors := newAnchorTables(t)
	old := pf
	pf = tables
	defer func() { pf = old }()
	open := link.PinholeChange{Interfaces: []string{"vtnet0"}, Open: holes("10.0.0.1 192.0.2.1")}
	if _, err := link.AskPinholes(t.Context(), c.(*net.UnixConn), link.PinholesReplace, open); err != nil || len(anchors.open(t)) != 1 {
		t.Errorf("pinholes: %v, open are %q; want it carried out", err, anchors.open(t))
	}
	for _, j := range []link.Job{{Name: "apply"}, {Name: "maintenance"}, {Name: "metrics"}, {Name: "counters", Args: []string{"clearip"}}, {Name: "hook", Args: []string{"pre", "hook_pre_a.sh"}}, {Name: link.Tables}} {
		ctrl, _ := startOn(t, c.(*net.UnixConn), j)
		if o := outcome(t, ctrl); o.Exit != 126 || !strings.Contains(o.Err, "safe mode") {
			t.Errorf("%s: %+v, want it refused for safe mode", j.Name, o)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "pfb_core_update.sh.ran")); err == nil {
		t.Error("the apply program ran")
	}
}
