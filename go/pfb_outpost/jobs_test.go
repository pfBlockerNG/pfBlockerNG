package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// jobRoot is a temp package folder holding the given programs (name: sh body), for the jobs a test serves from it.
func jobRoot(t *testing.T, programs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range programs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// startJob serves one link's jobs as the Outpost does and sends j from Core's end with stdin empty, stdout and stderr
// into the returned pipe's read end and extra as fds 3, 4...
func startJob(t *testing.T, dir string, j link.Job, extra ...*os.File) (ctrl *net.UnixConn, out *os.File) {
	t.Helper()
	return startOn(t, serving(t, dir), j, extra...)
}

// serving is Core's end of a link whose jobs are served from dir as the Outpost does.
func serving(t *testing.T, dir string) *net.UnixConn {
	t.Helper()
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	// a failed test reaps what its jobs left running: each job leads a session of its own, and no test here runs in parallel
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		out, _ := exec.Command("pgrep", "-P", strconv.Itoa(os.Getpid())).Output()
		for _, f := range strings.Fields(string(out)) {
			if pid, _ := strconv.Atoi(f); pid > 0 {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}
	})
	go serveJobs(mine, dir, filepath.Join(dir, "pfb-core"), newListeners(dir, dir, "", t.Logf), nil, t.Logf)
	c, err := net.FileConn(theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.UnixConn)
}

// startOn sends j on Core's end c, as startJob does.
func startOn(t *testing.T, c *net.UnixConn, j link.Job, extra ...*os.File) (ctrl *net.UnixConn, out *os.File) {
	t.Helper()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	t.Cleanup(func() { _ = r.Close() })
	_ = r.SetReadDeadline(time.Now().Add(watchdog)) // a job that never writes its line fails the read, not hangs it
	ctrl, err = link.Start(c, j, append([]*os.File{null, w, w}, extra...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	return ctrl, r
}

func outcome(t *testing.T, ctrl *net.UnixConn) link.Outcome {
	t.Helper()
	_ = ctrl.SetReadDeadline(time.Now().Add(watchdog))
	var o link.Outcome
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
		t.Fatalf("STUCK or broken: no outcome: %v", err)
	}
	return o
}

func line(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	s, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the job's output: %v", err)
	}
	return strings.TrimSpace(s)
}

const echoArgs = "#!/bin/sh\necho \"$0 $*\"\n"

func TestEachJobRunsExactlyItsCompiledProgram(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": echoArgs, "pfb_core_update.sh": echoArgs,
		"pfb_core_maintenance.sh": echoArgs, "pfb_core_metrics.sh": echoArgs, "pfb_core_counters.sh": echoArgs,
		"hooks/hook_pre_a.sh": echoArgs})
	for _, c := range []struct {
		job  link.Job
		want string
	}{
		{link.Job{Name: "settings"}, dir + "/pfb_core_settings.sh "},
		{link.Job{Name: "apply"}, dir + "/pfb_core_update.sh "},
		{link.Job{Name: "maintenance"}, dir + "/pfb_core_maintenance.sh "},
		{link.Job{Name: "metrics"}, dir + "/pfb_core_metrics.sh "},
		{link.Job{Name: "counters", Args: []string{"clearip", "cleardnsbl"}}, dir + "/pfb_core_counters.sh clearip cleardnsbl"},
		{link.Job{Name: "hook", Args: []string{"pre", "hook_pre_a.sh"}}, dir + "/hooks/hook_pre_a.sh "},
	} {
		ctrl, out := startJob(t, dir, c.job)
		if o := outcome(t, ctrl); o.Exit != 0 || o.Err != "" {
			t.Errorf("%s: outcome %+v, want exit 0", c.job.Name, o)
		}
		if got := line(t, bufio.NewReader(out)); got != strings.TrimSpace(c.want) {
			t.Errorf("%s ran %q, want %q", c.job.Name, got, strings.TrimSpace(c.want))
		}
	}
}

func TestARequestOutsideTheJobTableIsRefusedAndRunsNothing(t *testing.T) {
	const ran = "#!/bin/sh\ntouch \"$RAN\"\n"
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": ran, "pfb_core_counters.sh": ran, "hooks/hook_pre_a.sh": ran})
	t.Setenv("RAN", filepath.Join(dir, "ran"))
	for _, j := range []link.Job{
		{Name: "shell"},
		{Name: "settings", Args: []string{"/bin/sh"}},
		{Name: "counters"},
		{Name: "counters", Args: []string{"clearip", "rm"}},
		{Name: "hook"},
		{Name: "hook", Args: []string{"hook_pre_a.sh"}},
		{Name: "hook", Args: []string{"install", "hook_pre_a.sh"}},
		{Name: "hook", Args: []string{"pre", "hook_pre_a.sh"}, Env: []string{"LD_PRELOAD=/tmp/x.so"}},
	} {
		ctrl, _ := startJob(t, dir, j)
		if o := outcome(t, ctrl); o.Exit != 126 || o.Err == "" {
			t.Errorf("%+v: outcome %+v, want refused (126 and why)", j, o)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("a refused job ran")
	}
}

func TestAHookGetsTheOutpostsEnvironmentWithTheRequestsPFBEntriesInstead(t *testing.T) {
	dir := jobRoot(t, map[string]string{"hooks/hook_post_env.sh": "#!/bin/sh\necho \"${PFB_WHEN}|${PFB_OWN-unset}|${HOME-unset}\"\n"})
	t.Setenv("PFB_OWN", "outposts")
	t.Setenv("HOME", "/root")
	ctrl, out := startJob(t, dir, link.Job{Name: "hook", Args: []string{"post", "hook_post_env.sh"}, Env: []string{"PFB_WHEN=post"}})
	if got := line(t, bufio.NewReader(out)); got != "post|unset|/root" {
		t.Errorf("the hook saw %q, want the request's PFB_WHEN, none of the Outpost's PFB_* and its HOME", got)
	}
	outcome(t, ctrl)
}

func TestAShHookWithoutAShebangRunsUnderSh(t *testing.T) {
	dir := jobRoot(t, map[string]string{"hooks/hook_pre_bare.sh": "echo bare\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "hook", Args: []string{"pre", "hook_pre_bare.sh"}})
	if got := line(t, bufio.NewReader(out)); got != "bare" {
		t.Errorf("the hook wrote %q, want sh to run it", got)
	}
	if o := outcome(t, ctrl); o.Exit != 0 {
		t.Errorf("outcome %+v, want exit 0", o)
	}
}

// A .py hook with no #! line fails to start: sh never runs it as shell code (issue #4322).
func TestAPyHookWithoutAShebangNeverRunsUnderSh(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "canary")
	dir := jobRoot(t, map[string]string{"hooks/hook_pre_bare.py": "touch '" + canary + "'\n"})
	ctrl, _ := startJob(t, dir, link.Job{Name: "hook", Args: []string{"pre", "hook_pre_bare.py"}})
	if o := outcome(t, ctrl); o.Exit != 126 || o.Err == "" {
		t.Errorf("outcome %+v, want exit 126 and why it did not start", o)
	}
	if _, err := os.Stat(canary); err == nil {
		t.Error("sh ran the Python hook as shell code")
	}
}

func TestTheJobGetsTheSentFilesAsItsDescriptors(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_update.sh": "#!/bin/sh\necho result >&3\nexit 4\n"})
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctrl, _ := startJob(t, dir, link.Job{Name: "apply"}, w)
	_ = w.Close()
	if o := outcome(t, ctrl); o.Exit != 4 {
		t.Errorf("outcome %+v, want the program's exit 4", o)
	}
	_ = r.SetReadDeadline(time.Now().Add(watchdog))
	if b, err := io.ReadAll(r); err != nil || string(b) != "result\n" {
		t.Errorf("fd 3 got %q (%v), want the program's result and its end", b, err)
	}
}

func TestAJobKilledByASignalReportsTheSignal(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_metrics.sh": "#!/bin/sh\nkill -KILL $$\n"})
	ctrl, _ := startJob(t, dir, link.Job{Name: "metrics"})
	if o := outcome(t, ctrl); o.Signal != int(syscall.SIGKILL) {
		t.Errorf("outcome %+v, want signal 9", o)
	}
}

// pids reads the pids a job script prints, one per line.
func pids(t *testing.T, out *os.File, n int) []int {
	t.Helper()
	r := bufio.NewReader(out)
	var got []int
	for range n {
		pid, err := strconv.Atoi(line(t, r))
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, pid)
	}
	return got
}

// pfSense's settings code is no arbitrary program: a config.xml write or the service reload it starts never dies half done.
func TestAHangupLeavesTheSettingsJobAndWhatItStartedRunning(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": "#!/bin/sh\nsleep 300 &\necho $!\necho $$\nwait\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "settings"})
	p := pids(t, out, 2)
	t.Cleanup(func() { _ = syscall.Kill(p[0], syscall.SIGKILL); _ = syscall.Kill(p[1], syscall.SIGKILL) })
	_ = ctrl.Close() // Core stopped waiting: its deadline, a cancel or its own exit
	time.Sleep(200 * time.Millisecond)
	if !running(p[0]) || !running(p[1]) {
		t.Error("the settings job or what it started died with its control channel, want them never signalled")
	}
}

func TestTermReachesAHooksOwnProcessAndAHangupKillsOnlyThatProcess(t *testing.T) {
	dir := jobRoot(t, map[string]string{"hooks/hook_pre_t.sh": "#!/bin/sh\ntrap 'exit 7' TERM\necho ready\nwhile :; do sleep 0.05; done\n",
		"hooks/hook_pre_k.sh": "#!/bin/sh\nsleep 300 &\necho $!\necho $$\nexec sleep 301\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "hook", Args: []string{"pre", "hook_pre_t.sh"}})
	line(t, bufio.NewReader(out))
	if _, err := ctrl.Write([]byte{link.Term}); err != nil {
		t.Fatal(err)
	}
	if o := outcome(t, ctrl); o.Exit != 7 {
		t.Errorf("outcome %+v, want the hook's TERM trap exit 7", o)
	}

	ctrl, out = startJob(t, dir, link.Job{Name: "hook", Args: []string{"pre", "hook_pre_k.sh"}})
	p := pids(t, out, 2)
	t.Cleanup(func() { _ = syscall.Kill(p[0], syscall.SIGKILL) })
	_ = ctrl.Close() // the grace after TERM ran out: Core KILLed the trampoline
	waitFor(t, func() bool { return !running(p[1]) })
	if !running(p[0]) {
		t.Error("a service the hook started died with it, want only the hook's own process KILLed")
	}
}

func TestAHangupLeavesAnApplyRunning(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_update.sh": "#!/bin/sh\necho $$\nexec sleep 300\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "apply"})
	p := pids(t, out, 1)
	t.Cleanup(func() { _ = syscall.Kill(p[0], syscall.SIGKILL) })
	_ = ctrl.Close() // Core restarted while its Update applied
	time.Sleep(200 * time.Millisecond)
	if !running(p[0]) {
		t.Error("the apply died with its control channel, want it never signalled")
	}
}

// Term, which the stand-in sends when it is TERMed (an admin's kill), never reaches a settings job either.
func TestTermNeverReachesTheSettingsJob(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": "#!/bin/sh\necho $$\nexec sleep 300\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "settings"})
	p := pids(t, out, 1)
	t.Cleanup(func() { _ = syscall.Kill(p[0], syscall.SIGKILL) })
	if _, err := ctrl.Write([]byte{link.Term}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if !running(p[0]) {
		t.Error("the settings job died of Term, want it never signalled")
	}
}

// Settings jobs run one at a time, in arrival order, even from two links (a Core and an earlier Core's worker): one Core gave
// up on never overlaps the next, nor finishes after it, as an unbound stop landing after a later start would.
func TestSettingsJobsRunOneAtATimeInArrivalOrder(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": "#!/bin/sh\necho start >> \"${0%/*}/log\"\nsleep 0.5\necho end >> \"${0%/*}/log\"\n"})
	log := filepath.Join(dir, "log")
	first, _ := startJob(t, dir, link.Job{Name: "settings"})
	waitFor(t, func() bool { b, _ := os.ReadFile(log); return len(b) > 0 })
	second, _ := startJob(t, dir, link.Job{Name: "settings"})
	_ = first.Close() // Core gave up on the first: it still runs to its end before the second starts
	outcome(t, second)
	if b, _ := os.ReadFile(log); string(b) != "start\nend\nstart\nend\n" {
		t.Errorf("settings jobs ran as %q, want one after the other", b)
	}
}

// Scenario: issue #1508, a punch Core gave up on at its deadline, whose restore would run before it.
// GIVEN a punch that has started and not yet changed pf WHEN Core gives up on it and sends the restore that undoes it
// THEN the restore starts once the punch has ended: the address does not leave its table after it was put back.
func TestIPHoleJobsRunOneAtATimeInArrivalOrder(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_iphole.sh": "#!/bin/sh\necho \"start $1\" >> \"${0%/*}/log\"\n" +
		"[ \"$1\" = restore ] || sleep 0.5\necho \"end $1\" >> \"${0%/*}/log\"\n"})
	log := filepath.Join(dir, "log")
	punch, _ := startJob(t, dir, link.Job{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.1"}})
	waitFor(t, func() bool { b, _ := os.ReadFile(log); return len(b) > 0 })
	restore, _ := startJob(t, dir, link.Job{Name: "iphole", Args: []string{"restore", "pfB_Abuse_v4", "192.0.2.1"}})
	_ = punch.Close()
	outcome(t, restore)
	if b, _ := os.ReadFile(log); string(b) != "start punch\nend punch\nstart restore\nend restore\n" {
		t.Errorf("iphole jobs ran as %q, want the restore after the punch", b)
	}
}

// A service the settings code started, as a reload restarting a daemon, outlives the program.
func TestWhatTheSettingsProgramStartedOutlivesIt(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_settings.sh": "#!/bin/sh\nsleep 300 >/dev/null 2>&1 &\necho $!\n"})
	ctrl, out := startJob(t, dir, link.Job{Name: "settings"})
	p := pids(t, out, 1)
	t.Cleanup(func() { _ = syscall.Kill(p[0], syscall.SIGKILL) })
	if o := outcome(t, ctrl); o.Exit != 0 {
		t.Errorf("outcome %+v, want exit 0", o)
	}
	time.Sleep(200 * time.Millisecond)
	if !running(p[0]) {
		t.Error("what the settings program started died when it exited, want it left running")
	}
}

// A long Update apply never holds up a settings call on the same link.
func TestAJobRunsWhileAnotherOnTheSameLinkStillRuns(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_update.sh": "#!/bin/sh\necho $$\nexec sleep 300\n", "pfb_core_settings.sh": "#!/bin/sh\n"})
	c := serving(t, dir)
	_, out := startOn(t, c, link.Job{Name: "apply"})
	p := pids(t, out, 1)
	t.Cleanup(func() { _ = syscall.Kill(p[0], syscall.SIGKILL) })
	ctrl, _ := startOn(t, c, link.Job{Name: "settings"})
	if o := outcome(t, ctrl); o.Exit != 0 {
		t.Errorf("outcome %+v, want the settings job done while the apply runs", o)
	}
}

// No job is a member of the Outpost's session, so nothing aimed at the Outpost's group or terminal reaches it.
func TestAJobRunsInASessionOfItsOwn(t *testing.T) {
	for _, job := range []string{"settings", "metrics"} {
		dir := jobRoot(t, map[string]string{"pfb_core_" + job + ".sh": "#!/bin/sh\necho $(ps -o sid= -p $$) $(ps -o sid= -p $PPID)\n"})
		ctrl, out := startJob(t, dir, link.Job{Name: job})
		if sids := strings.Fields(line(t, bufio.NewReader(out))); len(sids) != 2 || sids[0] == sids[1] {
			t.Errorf("%s job and Outpost sessions %q, want two different ones", job, sids)
		}
		outcome(t, ctrl)
	}
}

func TestARequestWithoutStdinStdoutAndStderrIsRefused(t *testing.T) {
	dir := jobRoot(t, map[string]string{"pfb_core_metrics.sh": "#!/bin/sh\n"})
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	ctrl, err := link.Start(serving(t, dir), link.Job{Name: "metrics"}, []*os.File{null, null})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	if o := outcome(t, ctrl); o.Exit != 126 || o.Err == "" {
		t.Errorf("outcome %+v, want refused (126 and why)", o)
	}
}

// A post hook after a large Update carries every changed alias's name: more than one small socket message holds.
func TestAHookRequestWithALargeEnvironmentRuns(t *testing.T) {
	dir := jobRoot(t, map[string]string{"hooks/hook_post_big.sh": "#!/bin/sh\necho ${#PFB_CHANGED_IP_ALIASES}\n"})
	big := strings.Repeat("pfB_smoke_alias_v4 ", 1000)
	ctrl, out := startJob(t, dir, link.Job{Name: "hook", Args: []string{"post", "hook_post_big.sh"}, Env: []string{"PFB_CHANGED_IP_ALIASES=" + big}})
	if got := line(t, bufio.NewReader(out)); got != strconv.Itoa(len(big)) {
		t.Errorf("the hook saw %s bytes of PFB_CHANGED_IP_ALIASES, want %d", got, len(big))
	}
	outcome(t, ctrl)
}

// issue #1508: Core's iphole job runs its program with an operation, a pfBlockerNG table and an address the Outpost checked;
// anything else is refused and runs nothing.
func TestTheIPHoleJobRunsItsProgramWithACheckedOperationTableAndAddress(t *testing.T) {
	const ran = "#!/bin/sh\necho \"$0 $*\"\ntouch \"$RAN\"\n"
	dir := jobRoot(t, map[string]string{"pfb_core_iphole.sh": ran})
	t.Setenv("RAN", filepath.Join(dir, "ran"))
	for _, args := range [][]string{
		{"punch", "pfB_Abuse_v4", "192.0.2.1"},
		{"restore", "pfB_Deny_Aggregated_v6", "2001:db8::1"},
	} {
		ctrl, out := startJob(t, dir, link.Job{Name: "iphole", Args: args})
		if o := outcome(t, ctrl); o.Exit != 0 || o.Err != "" {
			t.Errorf("%q: outcome %+v, want exit 0", args, o)
		}
		if got, want := line(t, bufio.NewReader(out)), dir+"/pfb_core_iphole.sh "+strings.Join(args, " "); got != want {
			t.Errorf("ran %q, want %q", got, want)
		}
	}
	if err := os.Remove(filepath.Join(dir, "ran")); err != nil {
		t.Fatal(err)
	}
	for _, j := range []link.Job{
		{Name: "iphole"},
		{Name: "iphole", Args: []string{"flush", "pfB_Abuse_v4", "192.0.2.1"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.0/24"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v4", "fe80::1%em0"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v6", "192.0.2.1"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v6", "fe80::1%em0"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v6", "::ffff:192.0.2.1"}},
		{Name: "iphole", Args: []string{"punch", "pfB_" + strings.Repeat("A", 25) + "_v4", "192.0.2.1"}},
		{Name: "iphole", Args: []string{"punch", "crowdsec_blacklists", "192.0.2.1"}},
		{Name: "iphole", Args: []string{"punch", "pfB_x;y_v4", "192.0.2.1"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.1", "extra"}},
		{Name: "iphole", Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.1"}, Env: []string{"PFB_X=1"}},
	} {
		ctrl, _ := startJob(t, dir, j)
		if o := outcome(t, ctrl); o.Exit != 126 || o.Err == "" {
			t.Errorf("%+v: outcome %+v, want refused (126 and why)", j, o)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("a refused iphole job ran")
	}
}

// issue #4706: Core also has the iphole job put a removed suppression back, a range or an address ("restore"), and take one
// removed Permit entry alone out of its table ("delete"); a punch still takes one address only.
func TestTheIPHoleJobRestoresARangeAndDeletesOneEntry(t *testing.T) {
	const ran = "#!/bin/sh\necho \"$0 $*\"\ntouch \"$RAN\"\n"
	dir := jobRoot(t, map[string]string{"pfb_core_iphole.sh": ran})
	t.Setenv("RAN", filepath.Join(dir, "ran"))
	for _, args := range [][]string{
		{"restore", "pfB_Abuse_v4", "192.0.2.0/24"},
		{"restore", "pfB_Abuse_v6", "2001:db8::/64"},
		{"delete", "pfB_Allow_v4", "192.0.2.9"},
		{"delete", "pfB_Allow_v6", "2001:db8::9"},
		{"delete", "pfB_Allow_v4", "198.51.100.0/24"},
	} {
		ctrl, out := startJob(t, dir, link.Job{Name: "iphole", Args: args})
		if o := outcome(t, ctrl); o.Exit != 0 || o.Err != "" {
			t.Errorf("%q: outcome %+v, want exit 0", args, o)
		}
		if got, want := line(t, bufio.NewReader(out)), dir+"/pfb_core_iphole.sh "+strings.Join(args, " "); got != want {
			t.Errorf("ran %q, want %q", got, want)
		}
	}
	if err := os.Remove(filepath.Join(dir, "ran")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"restore", "pfB_Abuse_v4", "192.0.2.0/33"},
		{"restore", "pfB_Abuse_v4", "2001:db8::/64"},
		{"restore", "pfB_Abuse_v6", "::ffff:192.0.2.0/120"},
		{"delete", "pfB_Allow_v6", "192.0.2.9"},
		{"delete", "pfB_Allow_v4", "192.0.2.9/"},
	} {
		ctrl, _ := startJob(t, dir, link.Job{Name: "iphole", Args: args})
		if o := outcome(t, ctrl); o.Exit != 126 || o.Err == "" {
			t.Errorf("%q: outcome %+v, want refused (126 and why)", args, o)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("a refused iphole job ran")
	}
}
