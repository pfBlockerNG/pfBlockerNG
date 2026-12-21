// Core beside an Outpost that is not its parent (#4759): it reaches the Outpost's jobs at the socket --jobs-socket names.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// socketOutpost is a fake Outpost for a Core started with --jobs-socket path. It may listen before that Core starts, or after it,
// and go away and come back meanwhile.
type socketOutpost struct {
	t        *testing.T
	path     string
	settings string // what the settings job answers
	unlocks  int    // the unlocks asked for, each a request of its own

	mu    sync.Mutex
	apply chan struct{} // each apply waits for it to close; nil: none
	jobs  []string      // each request: its name, its arguments and what it reads on its fd 0, in order of arrival
}

func newSocketOutpost(t *testing.T) *socketOutpost {
	t.Helper()
	return &socketOutpost{t: t, path: filepath.Join(scratchDir(t), "jobs.sock")}
}

func (o *socketOutpost) listen() *linktest.Server {
	o.t.Helper()
	return linktest.Listen(o.t, o.path, o.serve, func(name string) (link.Bound, []*os.File) {
		o.saw(name)
		return link.Bound{}, nil
	})
}

func (o *socketOutpost) saw(job string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.jobs = append(o.jobs, job)
}

func (o *socketOutpost) serve(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome {
	line := strings.Join(append([]string{j.Name}, j.Args...), " ")
	if j.Name == link.Tables {
		if len(files) == 1 {
			list, err := link.ReadList(files[0], j.Args[len(j.Args)-1])
			if err != nil {
				o.t.Errorf("%s: %v", line, err)
			}
			line += ": " + string(list)
		}
		o.saw(line)
		exists := link.TableCount{N: 1, Exists: true}
		_ = link.WriteTables(ctrl, link.TablesAnswer{Counts: map[string]link.TableCount{"v4": exists, "v6": {Exists: true}}})
		return link.Outcome{}
	}
	in, _ := io.ReadAll(files[0])
	o.saw(line + ": " + string(in))
	switch j.Name {
	case "settings":
		_, _ = io.WriteString(files[1], o.settings)
	case "apply":
		o.mu.Lock()
		held := o.apply
		o.mu.Unlock()
		if held != nil {
			<-held
		}
	}
	return link.Outcome{}
}

// holdApply has each apply from now on wait for held to close; nil: none waits.
func (o *socketOutpost) holdApply(held chan struct{}) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.apply = held
}

// asked is how many requests so far start with prefix and hold part.
func (o *socketOutpost) asked(prefix, part string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, j := range o.jobs {
		if strings.HasPrefix(j, prefix) && strings.Contains(j, part) {
			n++
		}
	}
	return n
}

// unlock asks Core for address's unlock alone, for an hour. Core answers before the unlock is carried out when its jobs take long.
func (o *socketOutpost) unlock(c *runningCore, address string) reply {
	o.t.Helper()
	o.unlocks++
	return c.post("SetTemporaryIPUnlocks", fmt.Sprintf(`{"requestId":"unlock-%d","unlocks":[{"address":%q,"table":"pfB_Abuse_v4","expires":%d}]}`,
		o.unlocks, address, clockNow().Add(time.Hour).Unix()))
}

// punched has Core unlock address, and waits until the Outpost was asked to punch it.
func (o *socketOutpost) punched(c *runningCore, address string) {
	o.t.Helper()
	if got := o.unlock(c, address); got.status != http.StatusOK {
		o.t.Fatalf("the unlock of %s = %d %s; want it taken", address, got.status, got.body)
	}
	waitFor(o.t, func() bool { return o.asked("iphole punch pfB_Abuse_v4 "+address+":", "") == 1 })
}

// queued has Core try to unlock address without an Outpost, which queues it, and waits until Core logged why, naming the socket.
func (o *socketOutpost) queued(c *runningCore, address string) {
	o.t.Helper()
	wantJSON(o.t, o.unlock(c, address), http.StatusOK, `{"queued": true}`)
	waitFor(o.t, func() bool {
		return slices.ContainsFunc(strings.Split(c.stderr.String(), "\n"), func(line string) bool {
			return strings.Contains(line, "punch of "+address+" in pfB_Abuse_v4") && strings.Contains(line, o.path)
		})
	})
}

// abuseStore is a resource store whose pfB_Abuse_v4 holds 192.0.2.0/24, as the flag that names it.
func abuseStore(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	if _, err := resources.Open(dir).Publish("ip-set/Abuse/ipv4", []string{"192.0.2.0/24"}, nil); err != nil {
		t.Fatal(err)
	}
	return []string{"--resource-dir", dir}
}

// GIVEN Core with --jobs-socket and its settings behind the Outpost
// WHEN an Update is asked for
// THEN the whole Update runs through the Outpost at the socket: the worker reads the settings and applies there
// WHEN the Outpost goes away during the next Update's apply, which never ends
// THEN that Update's worker ends, and the Update failed
// WHEN an Outpost listens there again
// THEN the same Core carries out an Update.
func TestAnUpdateRunsOverTheJobsSocketAndEndsWithItsOutpost(t *testing.T) {
	holdQuarters(t)
	o := newSocketOutpost(t)
	o.settings = readReply(t, 5, nil)
	outpost := o.listen()
	flags, _ := loopFlags(t)
	c := startCore(t, scratchDir(t), append([]string{"--jobs-socket", o.path, "--settings-backend-cmd", "outpost:settings",
		"--update-cmd", "outpost:apply", "--update-loop"}, flags...)...)
	start := func(id string) {
		t.Helper()
		wantJSON(t, c.post("StartUpdate", `{"requestId":"`+id+`","trigger":"manual"}`), http.StatusOK, `{}`)
	}
	ends := func(result string) updateView {
		t.Helper()
		v := c.waitFinished("manual")
		if v.Update.Result != result {
			t.Fatalf("the Update = %+v, want it to end as %s", v, result)
		}
		return v
	}

	start("u1")
	if end := ends("success"); !strings.Contains(end.Log, "settings revision 5") {
		t.Errorf("the Update's log %q, want the settings the Outpost gave", end.Log)
	}
	if n := o.asked("apply", `"version":2`); n != 1 {
		t.Errorf("the Outpost was asked for %d applies with a version 2 request, want 1", n)
	}

	held := make(chan struct{})
	t.Cleanup(func() { close(held) })
	o.holdApply(held)
	start("u2")
	waitFor(t, func() bool { return o.asked("apply", "") == 2 })
	outpost.Stop()
	ends("failed")

	o.holdApply(nil)
	o.listen()
	start("u3")
	ends("success")
}

// GIVEN Core with --jobs-socket, started before its Outpost
// WHEN an Update is asked for
// THEN it fails, its log names the socket, and the next one succeeds once the Outpost listens.
func TestAnUpdateWithoutItsOutpostFailsNamingTheSocket(t *testing.T) {
	holdQuarters(t)
	o := newSocketOutpost(t)
	flags, _ := loopFlags(t)
	c := startCore(t, scratchDir(t), append([]string{"--jobs-socket", o.path, "--update-cmd", "outpost:apply", "--update-loop"}, flags...)...)
	c.initialize()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), http.StatusOK, `{}`)
	if end := c.waitFinished("manual"); end.Update.Result != "failed" || !strings.Contains(end.Log, o.path) {
		t.Errorf("the Update without an Outpost = %+v, want it failed with a log that names %s", end, o.path)
	}
	o.listen()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"u2","trigger":"manual"}`), http.StatusOK, `{}`)
	if end := c.waitFinished("manual"); end.Update.Result != "success" || o.asked("apply", "") != 1 {
		t.Errorf("the Update after the Outpost came = %+v and %d applies, want a success with one", end, o.asked("apply", ""))
	}
}

// GIVEN Core with --jobs-socket, started before its Outpost
// WHEN an address is unlocked while no Outpost listens, before the first one came and after it went away
// THEN the unlock is queued, Core's log names the socket, and Core serves its API
// WHEN an Outpost listens, the first time and again, and the next try comes
// THEN the same Core has it punch that address, without another request.
func TestAnIPUnlockFindsTheOutpostThatListensAtTheTime(t *testing.T) {
	clk := useWallClock(t, time.Unix(1_900_000_000, 0))
	o := newSocketOutpost(t)
	c := startCore(t, scratchDir(t), append([]string{"--jobs-socket", o.path}, abuseStore(t)...)...)
	for round := range 2 {
		address := fmt.Sprintf("192.0.2.%d", 10+round)
		o.queued(c, address)
		wantJSON(t, c.post("GetVersion", `{}`), http.StatusOK, versionReply)

		outpost := o.listen()
		clk.set(clk.Now().Add(undoRetryMax)) // Core logs the reason once the wait for the next try runs
		waitFor(t, func() bool { return o.asked("iphole punch pfB_Abuse_v4 "+address+":", "") == 1 })
		outpost.Stop()
	}
}

// GIVEN Core with --jobs-socket and the CrowdSec bouncer on, started before its Outpost
// THEN the bouncer does not start, and Core's log names the socket
// WHEN the Outpost listens and the settings are read again
// THEN the bouncer fills its tables through it, with the list of banned addresses, and cuts their connections
// WHEN the Outpost went away and another listens, and the filter was reloaded
// THEN Core answers the reload's notice without pfB-DNS too, and the bouncer's next pull checks its tables there.
func TestTheBouncersTablesAreKeptOverTheJobsSocket(t *testing.T) {
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/decisions/stream" {
			_, _ = io.WriteString(w, `{"new":[{"id":1,"origin":"crowdsec","scope":"Ip","type":"ban","value":"192.0.2.66","duration":"4h","scenario":"s"}],"deleted":[]}`)
		}
	}))
	defer lapi.Close()
	o := newSocketOutpost(t)
	f := newFakeAdapter(t, crowdSecReply(t, 5, map[string]any{"enabled": true, "lapiUrl": lapi.URL + "/", "apiKey": "s3cretBouncerKey-1"}, true))
	c := startCore(t, scratchDir(t), "--jobs-socket", o.path, "--settings-backend-cmd", f.path)
	waitFor(t, func() bool {
		return slices.ContainsFunc(strings.Split(c.stderr.String(), "\n"), func(line string) bool {
			return strings.Contains(line, "the bouncer could not start") && strings.Contains(line, o.path)
		})
	})

	outpost := o.listen()
	if got := c.post("SettingsChanged", `{}`); got.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	waitFor(t, func() bool {
		return o.asked("tables replace v4 ", ": 192.0.2.66\n") == 1 && o.asked("tables kill ", ": 192.0.2.66\n") == 1
	})

	waitFor(t, func() bool { return o.asked("tables counters", "") >= 2 && outpost.Open() == 0 }) // the first pull is done
	outpost.Stop()
	o.listen()
	before := o.asked("tables counts", "")
	if got := c.post("FilterReloaded", `{}`); got.status != http.StatusOK {
		t.Fatalf("FilterReloaded = %d %s", got.status, got.body)
	}
	waitFor(t, func() bool { return o.asked("tables counts", "") > before })
}

// GIVEN Core with --jobs-socket and --dns-host
// WHEN it starts, its settings change and it stops
// THEN pfB-DNS answers on sockets Core bound itself, and the Outpost was asked for no listener.
func TestWithTheJobsSocketPfbDNSServesOnCoresOwnSockets(t *testing.T) {
	o := newSocketOutpost(t)
	outpost := o.listen()
	h, _ := startOwnCore(t, nil, "--jobs-socket", o.path)
	if !h.blocked("blocked.example") || !h.forwarded("free.example") {
		t.Error("pfB-DNS does not serve")
	}
	if got := h.post("SettingsChanged", `{}`); got.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	h.stop()

	// a request of the test's own, after all of Core's: the Outpost has accepted theirs before it, and then read them all
	mark, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: o.path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer mark.Close()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	if _, err := link.AskTables(ctx, mark, []string{"mark"}, nil); err != nil {
		t.Fatalf("STUCK/ENVIRONMENT: the fake Outpost does not answer: %v", err)
	}
	_ = mark.Close()
	waitFor(t, func() bool { return outpost.Open() == 0 })
	if n := o.asked("tables mark", ""); n != 1 {
		t.Fatalf("the fake Outpost saw %d of the test's own requests, want 1", n)
	}
	if n := o.asked("listeners", ""); n != 0 {
		t.Errorf("the Outpost was asked for its listeners %d times, want never", n)
	}
}

// GIVEN Core with --jobs-socket and --dns-host, and no Outpost
// THEN pfB-DNS and the API serve.
func TestWithoutItsOutpostCoreServesDNSAndItsAPI(t *testing.T) {
	o := newSocketOutpost(t)
	h, _ := startOwnCore(t, nil, append([]string{"--jobs-socket", o.path}, abuseStore(t)...)...)
	o.queued(h.runningCore, "192.0.2.1")
	if !h.blocked("blocked.example") || !h.forwarded("free.example") {
		t.Error("pfB-DNS does not serve")
	}
	wantJSON(t, h.post("GetVersion", `{}`), http.StatusOK, versionReply)
}

// GIVEN Core with --firewall-events and no link to an Outpost
// WHEN the platform sends a firewall event, and pfB-DNS blocks a name
// THEN Core takes the event and writes its row, with the names dns_platform.json gives, and pfB-DNS's row is in unified.log.
func TestFirewallEventsAreLoggedWithoutAnOutpost(t *testing.T) {
	geoip := t.TempDir()
	h, _ := startOwnCore(t, nil, "--firewall-events", "--geoip-dir", geoip)
	doc := filepath.Join(h.state, "dns_platform.json")
	var facts map[string]any
	if err := json.Unmarshal([]byte(readFile(t, doc)), &facts); err != nil {
		t.Fatal(err)
	}
	facts["firewall"] = map[string]any{"state": "loaded", "interfaces": map[string]string{"em0": "WAN"}}
	replaceFile(t, doc, jsonString(t, facts), 0o600)
	wantJSON(t, h.post("PlatformChanged", `{}`), http.StatusOK, `{}`)

	rows := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(h.dir, "log", name))
		return string(b)
	}
	if got := h.post("FirewallEvents", eventsBody(t, "a-0", 0, blocked("198.51.100.1"))); got.status != http.StatusOK {
		t.Fatalf("FirewallEvents = %d %s, want the event taken", got.status, got.body)
	}
	waitFor(t, func() bool { return strings.Contains(rows("ip_block.log"), "198.51.100.1") })
	n := 0
	// the document is read after PlatformChanged's answer: the events go on until one has the name. None is like the one before it,
	// as a repeat gets its first one's row again, with the names of that time (#4789).
	waitFor(t, func() bool {
		n++
		h.post("FirewallEvents", eventsBody(t, "a-"+strconv.Itoa(n), 0, blocked("198.51.100."+strconv.Itoa(1+n%2))))
		return strings.Contains(rows("ip_block.log"), ",WAN,")
	})
	h.ask("blocked.example", dnsmessage.TypeA)
	waitFor(t, func() bool {
		return strings.Contains(rows("unified.log"), "198.51.100.1") && strings.Contains(rows("unified.log"), "blocked.example")
	})
}

// --jobs-socket is another way to the one link, so it excludes --jobs-fd, and its path is absolute: each refusal is a usage error
// that names the flag.
func TestTheJobsSocketFlagIsRefusedWhenItCannotWork(t *testing.T) {
	for name, tc := range map[string]struct {
		extra []string
		want  string
	}{
		"relative path":    {[]string{"--jobs-socket", "run/jobs.sock"}, `"run/jobs.sock" is not an absolute path`},
		"with the fd link": {[]string{"--jobs-socket", "/run/jobs.sock", "--jobs-fd", "4"}, "--jobs-socket and --jobs-fd exclude each other"},
	} {
		t.Run(name, func(t *testing.T) {
			stopped, cancel := context.WithCancel(context.Background())
			cancel()
			var stderr bytes.Buffer
			if code := run(stopped, coreArgs(scratchDir(t), "run", tc.extra...), &stderr); code != 2 || !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("run = %d, stderr %q; want 2 and %q", code, stderr.String(), tc.want)
			}
		})
	}
}

// GIVEN Core with --jobs-socket and the CrowdSec bouncer on
// WHEN it asks its Outpost for many jobs and tables, and, without one, fails to
// THEN it holds no connection and no descriptor more than before. No collection runs, which could close a forgotten one.
func TestRequestsOverTheJobsSocketLeaveNoDescriptorOpen(t *testing.T) {
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"new":[],"deleted":[]}`)
	}))
	defer lapi.Close()
	o := newSocketOutpost(t)
	outpost := o.listen()
	f := newFakeAdapter(t, crowdSecReply(t, 5, map[string]any{"enabled": true, "lapiUrl": lapi.URL + "/", "apiKey": "s3cretBouncerKey-1"}, true))
	c := startCore(t, scratchDir(t), append([]string{"--jobs-socket", o.path, "--settings-backend-cmd", f.path}, abuseStore(t)...)...)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	open := func() int {
		ents, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}
	o.punched(c, "192.0.2.1")
	waitFor(t, func() bool { return o.asked("tables counters", "") >= 2 && outpost.Open() == 0 })
	before := open()
	const rounds = 5
	for i := range rounds {
		o.punched(c, fmt.Sprintf("192.0.2.%d", 10+i))
		asked := o.asked("tables counts", "")
		c.post("FilterReloaded", `{}`)
		waitFor(t, func() bool { return o.asked("tables counts", "") > asked })
	}
	last := 0
	defer func() {
		if t.Failed() {
			t.Logf("%d descriptors open, want at most the %d of before", last, before)
		}
	}()
	waitFor(t, func() bool { last = open(); return outpost.Open() == 0 && last <= before })
	outpost.Stop()
	before-- // the fake Outpost's listener, which the count before held, is closed
	for i := range rounds {
		o.queued(c, fmt.Sprintf("192.0.2.%d", 50+i))
	}
	waitFor(t, func() bool { last = open(); return last <= before })
}

// GIVEN Core with --jobs-socket, and its settings and Updates behind the Outpost
// WHEN it reads its settings and runs Updates many times
// THEN it holds no connection and no descriptor more than before. No collection runs, which could close a forgotten one.
func TestUpdatesAndSettingsOverTheJobsSocketLeaveNoDescriptorOpen(t *testing.T) {
	holdQuarters(t)
	o := newSocketOutpost(t)
	o.settings = readReply(t, 5, nil)
	outpost := o.listen()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	flags, _ := loopFlags(t)
	c := startCore(t, scratchDir(t), append([]string{"--jobs-socket", o.path, "--settings-backend-cmd", "outpost:settings",
		"--update-cmd", "outpost:apply", "--update-loop"}, flags...)...)
	open := func() int {
		ents, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}
	round := func(i int) {
		t.Helper()
		asked := o.asked("settings", "")
		if got := c.post("SettingsChanged", `{}`); got.status != http.StatusOK {
			t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
		}
		waitFor(t, func() bool { return o.asked("settings", "") > asked })
		wantJSON(t, c.post("StartUpdate", fmt.Sprintf(`{"requestId":"u%d","trigger":"manual"}`, i)), http.StatusOK, `{}`)
		if end := c.waitFinished("manual"); end.Update.Result != "success" {
			t.Fatalf("the Update = %+v, want a success", end)
		}
		waitFor(t, func() bool { return outpost.Open() == 0 })
	}
	round(0)
	before := open()
	for i := range 3 {
		round(i + 1)
	}
	waitFor(t, func() bool { return open() <= before })
}
