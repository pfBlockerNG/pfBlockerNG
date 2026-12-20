// Core's own SPOA listener, the Unix socket --spoa-socket names, where no Outpost hands it one (#5093).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// spoaCore is a Core beside an Outpost at --jobs-socket, with its settings in the platform's file and the deny list pfB_Bad_v4.
type spoaCore struct {
	*runningCore
	dir, file string
	revision  int
}

var (
	spoaOff      = map[string]any{"spoa": map[string]any{"enabled": false}}
	spoaLists    = map[string]any{"spoa": map[string]any{"enabled": true}}
	spoaCrowdSec = map[string]any{"crowdsec": map[string]any{"enabled": true, "spoa": true}}
)

func startSPOACore(t *testing.T, dir string, values map[string]any, extra ...string) *spoaCore {
	t.Helper()
	deny := filepath.Join(dir, "db", "deny")
	if err := os.MkdirAll(deny, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deny, "Bad_v4.txt"), []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &spoaCore{dir: dir, file: filepath.Join(dir, "settings.json"), revision: 1}
	replaceFile(t, c.file, settingsDocument(t, c.revision, values), 0o600)
	c.runningCore = startCore(t, dir, append([]string{"--jobs-socket", filepath.Join(dir, "jobs.sock"), "--settings-file", c.file,
		"--db-dir", filepath.Join(dir, "db")}, extra...)...)
	return c
}

// set has the platform write values and tell Core, which carries on running.
func (c *spoaCore) set(values map[string]any) {
	c.t.Helper()
	c.revision++
	replaceFile(c.t, c.file, settingsDocument(c.t, c.revision, values), 0o600)
	if got := c.post("SettingsChanged", `{}`); got.status != http.StatusOK {
		c.t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
}

// listens is what GetSPOAStatus says of the listener: where it listens, and why it does not.
func (c *spoaCore) listens() (listen, why string) {
	c.t.Helper()
	got := c.post("GetSPOAStatus", `{}`)
	var st struct {
		Listen      string `json:"listen"`
		ListenError string `json:"listenError"`
	}
	if err := json.Unmarshal(got.body, &st); err != nil || got.status != http.StatusOK {
		c.t.Fatalf("GetSPOAStatus = %d %s", got.status, got.body)
	}
	return st.Listen, st.ListenError
}

// wantListen fails the test unless Core says it listens on listen and reports no fault.
func (c *spoaCore) wantListen(when, listen string) {
	c.t.Helper()
	if got, why := c.listens(); got != listen || why != "" {
		c.t.Errorf("%s: GetSPOAStatus listen %q, listenError %q; want %q and no error", when, got, why, listen)
	}
}

// remediationAt is what HAProxy is told of address at the SPOA socket: ban or allow.
func remediationAt(t *testing.T, socket, address string) string {
	t.Helper()
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatalf("HAProxy cannot connect: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(watchdog))
	hello, _ := spoa.EncodeKVList([]spoa.KV{
		{Key: "supported-versions", Value: spoa.StringValue("2.0")},
		{Key: "max-frame-size", Value: spoa.Uint32Value(16384)},
		{Key: "capabilities", Value: spoa.StringValue("pipelining")},
	})
	if err := spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeHaproxyHello, Flags: spoa.FrameFlagFin, Payload: hello}); err != nil {
		t.Fatal(err)
	}
	if f, err := spoa.ReadFrame(c, 16384); err != nil || f.Type != spoa.FrameTypeAgentHello {
		t.Fatalf("hello = %+v, %v; want the agent's hello", f, err)
	}
	check := append(spoa.EncodeString(nil, "pfb-check"), 1)
	check, _ = spoa.EncodeValue(spoa.EncodeString(check, "src-ip"), spoa.IPValue(netip.MustParseAddr(address)))
	if err := spoa.WriteFrame(c, spoa.Frame{Type: spoa.FrameTypeNotify, Flags: spoa.FrameFlagFin, StreamID: 1, FrameID: 1, Payload: check}); err != nil {
		t.Fatal(err)
	}
	ack, err := spoa.ReadFrame(c, 16384)
	if err != nil || ack.Type != spoa.FrameTypeAck {
		t.Fatalf("check of %s = %+v, %v; want its ACK", address, ack, err)
	}
	for _, answer := range []string{"ban", "allow"} {
		action, _ := spoa.EncodeActions([]spoa.Action{spoa.SetTxnVar("remediation", spoa.StringValue(answer))})
		if bytes.Contains(ack.Payload, action) {
			return answer
		}
	}
	t.Fatalf("check of %s = %q, want a remediation", address, ack.Payload)
	return ""
}

func wantAnswers(t *testing.T, socket string) {
	t.Helper()
	for address, want := range map[string]string{"198.51.100.7": "ban", "192.0.2.1": "allow"} {
		if got := remediationAt(t, socket, address); got != want {
			t.Errorf("HAProxy is told %q of %s, want %q", got, address, want)
		}
	}
}

// Scenario (#5093): GIVEN Core over --jobs-socket with SPOA on, for the lists or for CrowdSec alone, and no --spoa-socket WHEN it
// runs THEN it says once in its log, and in GetSPOAStatus, that SPOA is on and Core listens nowhere, and why. With SPOA off there is
// nothing to say, and a CrowdSec that is off does not turn it on.
func TestCoreSaysThatSPOAIsOnAndListensNowhere(t *testing.T) {
	const line = "cannot listen for SPOA: Core was given no --spoa-socket"
	for _, c := range []struct {
		name   string
		values map[string]any
		on     bool
	}{
		{"the lists", spoaLists, true},
		{"CrowdSec alone", spoaCrowdSec, true},
		{"off", spoaOff, false},
		{"CrowdSec's with CrowdSec off", map[string]any{"crowdsec": map[string]any{"enabled": false, "spoa": true}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			core := startSPOACore(t, scratchDir(t), c.values)
			core.set(c.values) // said once
			wantWhy, wantLines := "", 0
			if c.on {
				wantWhy, wantLines = "Core was given no --spoa-socket", 1
			}
			if listen, why := core.listens(); listen != "" || why != wantWhy {
				t.Errorf("GetSPOAStatus listen %q, listenError %q; want no listener and %q", listen, why, wantWhy)
			}
			if n := strings.Count(core.stderr.String(), line); n != wantLines {
				t.Errorf("the log says %q %d times, want %d", line, n, wantLines)
			}
		})
	}
}

// GIVEN --spoa-socket WHEN the settings turn SPOA on, off and on again, for the lists or for CrowdSec alone THEN HAProxy is answered on
// the socket while it is on, and there is no socket while it is off; Core is not started again.
func TestHAProxyIsAnsweredOnTheSPOASocketWhileSPOAIsOn(t *testing.T) {
	dir := scratchDir(t)
	socket := filepath.Join(dir, "spoa", "core.sock")
	c := startSPOACore(t, dir, spoaOff, "--spoa-socket", socket)
	wantOff := func(when string) {
		t.Helper()
		c.wantListen(when, "")
		if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %s is there (%v), want no socket", when, socket, err)
		}
	}
	wantOff("off at the start")

	c.set(spoaLists)
	c.wantListen("the lists on", socket)
	wantAnswers(t, socket)
	wantModeAndGroup(t, socket, 0o600, os.Getegid()) // no --spoa-socket-group: Core's user alone
	wantModeAndGroup(t, filepath.Dir(socket), 0o700, os.Getegid())

	c.set(spoaOff)
	wantOff("off again")

	c.set(spoaCrowdSec)
	c.wantListen("CrowdSec alone", socket)
	if got := remediationAt(t, socket, "198.51.100.7"); got != "allow" {
		t.Errorf("without the lists HAProxy is told %q of a listed address, want allow", got)
	}

	if code := c.stop(); code != 0 {
		t.Errorf("run = %d after the stop, want 0", code)
	}
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after the stop %s is there (%v), want it removed", socket, err)
	}
}

// GIVEN --spoa-socket-group WHEN Core listens THEN the socket and its folder are that group's, whose members can connect; the API's
// socket and folder stay Core's user's alone.
func TestTheSPOASocketsGroupReachesItAndNotTheAPI(t *testing.T) {
	gid := socketGroup(t)
	dir := scratchDir(t)
	socket := filepath.Join(dir, "spoa", "core.sock")
	startSPOACore(t, dir, spoaLists, "--spoa-socket", socket, "--spoa-socket-group", strconv.Itoa(gid))
	wantAnswers(t, socket)
	wantModeAndGroup(t, socket, 0o660, gid)
	wantModeAndGroup(t, filepath.Dir(socket), 0o750, gid)
	wantModeAndGroup(t, filepath.Join(dir, "run", "api.sock"), 0o600, os.Getegid())
	wantModeAndGroup(t, filepath.Join(dir, "run"), 0o700, os.Getegid())
}

// GIVEN a path Core cannot listen on WHEN SPOA is on THEN Core runs on, logs the reason once however often the settings change, and
// reports it; once the path is free the next SettingsChanged has it listen, and the fault is gone.
func TestAnSPOASocketCoreCannotMakeIsReported(t *testing.T) {
	dir := scratchDir(t)
	socket := filepath.Join(dir, "spoa", "core.sock")
	if err := os.Mkdir(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := startSPOACore(t, dir, spoaLists, "--spoa-socket", socket)
	c.set(spoaLists)
	reason := socket + " exists and is not a socket"
	if listen, why := c.listens(); listen != "" || why != reason {
		t.Errorf("GetSPOAStatus listen %q, listenError %q; want no listener and %q", listen, why, reason)
	}
	if n := strings.Count(c.stderr.String(), "cannot listen for SPOA: "+reason); n != 1 {
		t.Errorf("the reason is logged %d times, want once", n)
	}
	if got, _ := os.ReadFile(socket); string(got) != "keep me" {
		t.Errorf("the file at the socket's path was changed: %q", got)
	}

	if err := os.Remove(socket); err != nil {
		t.Fatal(err)
	}
	c.set(spoaLists)
	c.wantListen("the path is free", socket)
	wantAnswers(t, socket)
}

// GIVEN the socket of a Core that was killed WHEN Core starts again THEN it replaces the socket, and HAProxy is answered there.
func TestCoreReplacesTheSPOASocketAKilledCoreLeft(t *testing.T) {
	dir := scratchDir(t)
	socket := filepath.Join(dir, "spoa", "core.sock")
	if err := os.Mkdir(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	if c, err := net.Dial("unix", socket); err == nil {
		c.Close()
		t.Fatal("the stale socket answers: the test proves nothing")
	}
	c := startSPOACore(t, dir, spoaLists, "--spoa-socket", socket)
	c.wantListen("over a stale socket", socket)
	wantAnswers(t, socket)
}

// GIVEN --dns-only, which leaves out what the other flags ask for (#4986) WHEN SPOA is on THEN Core makes no SPOA socket.
func TestDNSOnlyModeMakesNoSPOASocket(t *testing.T) {
	dir := scratchDir(t)
	socket := filepath.Join(dir, "spoa", "core.sock")
	c := startSPOACore(t, dir, spoaLists, "--spoa-socket", socket, "--dns-host", "--dns-only", "--log-dir", filepath.Join(dir, "log"))
	c.wantListen("DNS only", "")
	if _, err := os.Lstat(filepath.Dir(socket)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s is there (%v), want nothing made", filepath.Dir(socket), err)
	}
}

// GIVEN Core's own socket WHEN a read of the settings that is no SettingsChanged finds SPOA turned on, then off THEN the socket comes and
// goes with it; and a change that is followed only once Core has closed its SPOA leaves no socket behind.
func TestTheSPOASocketFollowsTheSettingsWhateverReadThem(t *testing.T) {
	socket := filepath.Join(scratchDir(t), "spoa", "core.sock")
	b := &csBackend{values: map[string]map[string]any{"spoa": {"enabled": false}}}
	eng, st, _ := spoaOver(t, t.TempDir(), b)
	defer eng.close()
	eng.own = &spoaSocket{path: socket, gid: -1}
	read := func(on bool) {
		t.Helper()
		setSettings(b, map[string]map[string]any{"spoa": {"enabled": on}})
		if _, err := st.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	read(true)
	waitFor(t, func() bool { return eng.status().Listen == socket })
	read(false)
	waitFor(t, func() bool { return eng.status().Listen == "" })

	eng.close()
	read(true)
	eng.follow()
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after the close %s is there (%v), want no socket", socket, err)
	}
}

// A command line that cannot work, or whose SPOA group would reach the API or Core's state, is a usage error that says why.
func TestTheSPOASocketFlagsAreRefusedWhenTheyCannotWork(t *testing.T) {
	dir := scratchDir(t)
	in := func(elem ...string) string { return filepath.Join(append([]string{dir}, elem...)...) }
	stopped, cancel := context.WithCancel(context.Background())
	cancel() // a run that wrongly starts stops at once
	const apart = "--spoa-socket needs a folder of its own, apart from --socket's and --state-dir"
	for _, c := range []struct {
		name, want string
		args       []string
	}{
		{"relative path", "is not an absolute path", []string{"--spoa-socket", "core.sock"}},
		{"group without the path", "--spoa-socket-group needs --spoa-socket", []string{"--spoa-socket-group", "0"}},
		{"unknown group", `--spoa-socket-group "pfb-no-such-group": group: unknown group pfb-no-such-group`,
			[]string{"--spoa-socket", in("spoa", "core.sock"), "--spoa-socket-group", "pfb-no-such-group"}},
		{"the Outpost's listeners", "--spoa-socket and --jobs-fd exclude each other", []string{"--spoa-socket", in("spoa", "core.sock"), "--jobs-fd", "9"}},
		{"the API's socket", apart, []string{"--spoa-socket", in("run", "api.sock")}},
		{"the API's folder", apart, []string{"--spoa-socket", in("run", "spoa.sock")}},
		{"inside the API's folder", apart, []string{"--spoa-socket", in("run", "spoa", "core.sock")}},
		{"around the API's folder", apart, []string{"--spoa-socket", in("core.sock")}},
		{"the state directory", apart, []string{"--spoa-socket", in("state", "core.sock")}},
		{"around the state directory", apart, []string{"--spoa-socket", in("own", "core.sock"), "--state-dir", in("own", "state")}},
		{"inside the state directory", apart, []string{"--spoa-socket", in("state", "spoa", "core.sock")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := run(stopped, coreArgs(dir, "run", c.args...), &stderr); code != 2 || !strings.Contains(stderr.String(), c.want) {
				t.Errorf("run = %d, stderr %q; want 2 and %q", code, stderr.String(), c.want)
			}
			if _, err := os.Lstat(in("state")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the state directory was made (%v); a refused start touches nothing", err)
			}
		})
	}
}
