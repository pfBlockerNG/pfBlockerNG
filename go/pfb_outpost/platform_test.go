package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// factsReply is the settings job's dns op answer: one interface, the Resolver, a host override, a static mapping, and Kea's IPv4
// socket kea4 as its only path.
func factsReply(kea4 string) string {
	return `{"version":1,"dns":{"interfaces":{"lan":{"state":"up","addresses":["192.168.1.1"]}},
 "resolver":{"enabled":true,"port":"53","backendPort":"5353","loopback":"127.0.0.1"},"system":{"hostname":"fw","domain":"home.arpa"},
 "hostOverrides":[{"host":"nas","domain":"home.arpa","addresses":["192.168.1.10"]}],"staticMaps":[{"hostname":"printer","address":"192.168.1.20"}],
 "kea":{"socket4":"` + kea4 + `","socket6":"","file4":"","file6":""}},
 "firewall":{"interfaces":{"em0":"WAN"},"clients":{"192.168.1.10":"nas"}}}`
}

// runPlatform runs src until the test ends and waits for its end: a poll after that would log in a test that is over, which panics.
func runPlatform(t *testing.T, src *platformSource) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Go(func() { src.run(t.Context()) })
	t.Cleanup(wg.Wait)
}

// askPlatform serves src's platform requests on a link as the Outpost does and asks for the document from Core's end.
func askPlatform(t *testing.T, src *platformSource) (platform.Document, error) {
	t.Helper()
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	go serveJobs(mine, t.TempDir(), localFeeds{}, nil, src, t.Logf)
	c, err := net.FileConn(theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), watchdogWait)
	defer cancel()
	raw, err := link.AskPlatform(ctx, c.(*net.UnixConn))
	if err != nil {
		return platform.Document{}, err
	}
	return platform.Decode(raw)
}

const watchdogWait = 10 * time.Second

// Scenario (#4448): Core's platform request is answered only once every section has had its first pass, with the facts regrouped
// into their sections and each Kea family on its own; Kea's paths, the driver's alone, never reach the document.
func TestThePlatformRequestAnswersAfterTheFirstPassWithoutKeasPaths(t *testing.T) {
	reply := factsReply(filepath.Join(t.TempDir(), "kea4.sock")) // nothing listens: the IPv4 family fails
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply), nil }, func() bool { return true }, t.Logf)
	answered := make(chan platform.Document, 1)
	go func() {
		d, err := askPlatform(t, src)
		if err != nil {
			t.Errorf("the platform request: %v", err)
		}
		answered <- d
	}()
	select {
	case <-answered:
		t.Fatal("the platform request was answered before the first pass")
	case <-time.After(50 * time.Millisecond): // an absence: bounded by the first pass, which run starts only below
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	var d platform.Document
	select {
	case d = <-answered:
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: no answer after the first pass")
	}
	dns := d.DNS
	if dns.Interfaces.State != platform.Loaded || dns.Interfaces.Interfaces["lan"].Addresses[0] != "192.168.1.1" ||
		dns.Resolver.State != platform.Loaded || dns.Resolver.BackendPort != "5353" || dns.System.Domain != "home.arpa" ||
		dns.Overrides.State != platform.Loaded || dns.Overrides.Hosts[0].Host != "nas" ||
		dns.DHCP.Static.State != platform.Loaded || dns.DHCP.Static.Maps[0].Hostname != "printer" {
		t.Errorf("the facts' sections = %+v", dns)
	}
	if f := d.Firewall; f.State != platform.Loaded || f.Interfaces["em0"] != "WAN" || f.Clients["192.168.1.10"] != "nas" {
		t.Errorf("the firewall section = %+v", f)
	}
	if v4, v6 := dns.DHCP.Leases.V4, dns.DHCP.Leases.V6; v4.State != platform.Failed || v6.State != platform.Absent {
		t.Errorf("Kea's families = v4 %+v, v6 %+v; want v4 failed (its socket is down) and v6 absent (no path)", v4, v6)
	}
	src.mu.Lock()
	encoded := src.encoded()
	src.mu.Unlock()
	if strings.Contains(encoded, "kea4.sock") {
		t.Errorf("the document names Kea's path: %s", encoded)
	}
}

// Scenario (#4448): facts the settings job cannot give fail each section they make, with a reason that names no path (the Outpost
// logs the details); a reply of another version fails them too; the Kea paths last read stay.
func TestFactsThatCannotBeReadFailTheirSections(t *testing.T) {
	reply, fail := factsReply("/run/kea4.sock"), false
	var logged strings.Builder
	src := newPlatformSource(func() ([]byte, error) {
		if fail {
			return nil, errors.New("/usr/local/bin/php exited 1")
		}
		return []byte(reply), nil
	}, nil, func(f string, a ...any) { fmt.Fprintf(&logged, f+"\n", a...) })
	src.readFacts(false)
	for _, c := range []struct {
		fail   bool
		reply  string
		reason string
	}{{true, reply, "the settings job's dns op failed"}, {false, `{"version":2,"dns":{}}`, "the settings job's dns reply is version 2, not 1"}} {
		fail, reply = c.fail, c.reply
		if changed, _ := src.readFacts(false); !changed {
			t.Errorf("facts failing with %q did not change the document", c.reason)
		}
		if f := src.doc.Firewall; f.State != platform.Failed || f.Reason != c.reason || f.Interfaces != nil {
			t.Errorf("firewall = %+v, want failed with %q and no data", f, c.reason)
		}
		for _, s := range src.doc.DNS.Sections() {
			if !s.Leases && s.Name != "acls" && (s.State != platform.Failed || s.Reason != c.reason) { // the ACL is walked, not read from the facts
				t.Errorf("%s = %+v, want failed with %q", s.Name, *s.Section, c.reason)
			}
		}
	}
	if !strings.Contains(logged.String(), "/usr/local/bin/php exited 1") {
		t.Errorf("the Outpost logged %q, want the settings job's error", logged.String())
	}
	if src.kea[0].Socket != "/run/kea4.sock" {
		t.Errorf("Kea's IPv4 socket = %q after a failed read, want the last one read", src.kea[0].Socket)
	}
	if changed, _ := src.readFacts(false); changed {
		t.Error("the same failure again counted as a change")
	}
}

// Scenario (#4448): a refresh (PHP told Core the settings or the platform changed) has read the facts once it returns, and Core is
// told only once the document changed; the same facts again tell it nothing.
func TestARefreshTellsCoreOnlyWhenTheDocumentChanged(t *testing.T) {
	var reads atomic.Int32
	reply := atomic.Value{}
	reply.Store(factsReply(""))
	told := make(chan struct{}, 4)
	src := newPlatformSource(func() ([]byte, error) { reads.Add(1); return []byte(reply.Load().(string)), nil },
		func() bool { told <- struct{}{}; return true }, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready

	src.refresh(ctx)
	if n := reads.Load(); n != 2 {
		t.Fatalf("after a refresh the facts were read %d times, want 2 (first pass and the refresh)", n)
	}
	reply.Store(strings.Replace(factsReply(""), "192.168.1.10", "192.168.1.11", 1))
	src.refresh(ctx)
	select {
	case <-told:
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: a changed host override was never told to Core")
	}
	select {
	case <-told:
		t.Error("Core was told twice: the unchanged refresh counted as a change")
	default:
	}
}

// Scenario (#4448): a Core that could not be told the document changed is told again on the next clock, though nothing changed since.
func TestACoreThatWasNotToldIsToldAgain(t *testing.T) {
	reply := atomic.Value{}
	reply.Store(factsReply(""))
	var tells atomic.Int32
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply.Load().(string)), nil },
		func() bool { return tells.Add(1) > 1 }, t.Logf)
	src.leasesEvery = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready
	reply.Store(strings.Replace(factsReply(""), "192.168.1.10", "192.168.1.11", 1))
	src.refresh(ctx)
	waitUntil(t, func() bool { return tells.Load() >= 2 })
	time.Sleep(50 * time.Millisecond) // an absence: ten lease clocks with nothing changed and Core told
	if n := tells.Load(); n != 2 {
		t.Errorf("Core was told %d times, want 2: once failing, once again", n)
	}
}

// Scenario (#4448): facts that name other Kea paths have the leases read at once, not on the lease clock.
func TestNewKeaPathsAreReadAtOnce(t *testing.T) {
	reply := atomic.Value{}
	reply.Store(factsReply(""))
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply.Load().(string)), nil }, func() bool { return true }, t.Logf)
	src.leasesEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready
	reply.Store(factsReply(filepath.Join(t.TempDir(), "kea4.sock"))) // nothing listens: the IPv4 family fails
	src.refresh(ctx)
	waitUntil(t, func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return src.doc.DNS.DHCP.Leases.V4.State == platform.Failed
	})
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(watchdogWait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("STUCK: condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

// Scenario (#4448): the platform request takes no data, and an Outpost that keeps no document refuses it.
func TestThePlatformRequestIsRefusedWithDataOrWithoutADocument(t *testing.T) {
	if _, err := askPlatform(t, nil); err == nil || !strings.Contains(err.Error(), "keeps no platform document") {
		t.Errorf("without a document: %v", err)
	}
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	go serveJobs(mine, t.TempDir(), localFeeds{}, nil, newPlatformSource(nil, nil, t.Logf), t.Logf)
	c, _ := net.FileConn(theirs)
	_ = theirs.Close()
	defer c.Close()
	ctrl, err := link.Start(c.(*net.UnixConn), link.Job{Name: link.Platform, Args: []string{"x"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(watchdogWait))
	buf := make([]byte, 256)
	n, _ := ctrl.Read(buf)
	if !strings.Contains(string(buf[:n]), "takes no data") {
		t.Errorf("a platform request with data was answered %q, want refused", buf[:n])
	}
}

// Scenario (#4448): SettingsChanged and PlatformChanged from PHP reach Core only once the Outpost has read the facts again, so
// that Core reads a document that holds what PHP changed; another method is forwarded at once.
func TestPHPsSettingsAndPlatformNoticesReachCoreOnceTheFactsAreRead(t *testing.T) {
	release := make(chan struct{})
	var reads atomic.Int32
	src := newPlatformSource(func() ([]byte, error) {
		if reads.Add(1) > 1 {
			select {
			case <-release:
			case <-time.After(watchdogWait): // a test that failed early sends no release
			}
		}
		return []byte(factsReply("")), nil
	}, func() bool { return true }, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready
	h := (&supervisor{platform: src, logf: t.Logf, listeners: newTestListeners(t, &fakePlatform{off: "pfbDns"})}).proxy()
	for _, c := range []struct {
		method    string
		refreshes bool
	}{{"GetDNSStatus", false}, {"SettingsChanged", true}, {"PlatformChanged", true}} {
		before := reads.Load()
		forwarded := make(chan struct{})
		go func() {
			defer close(forwarded)
			defer func() { // Core is down: the proxy aborts the request once it forwards it
				if p := recover(); p != nil && p != http.ErrAbortHandler {
					t.Errorf("%s panicked: %v", c.method, p)
				}
			}()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/"+c.method, strings.NewReader("{}")))
		}()
		if c.refreshes {
			waitUntil(t, func() bool { return reads.Load() > before })
			select {
			case <-forwarded:
				t.Errorf("%s was forwarded before the facts were read", c.method)
			case <-time.After(50 * time.Millisecond): // an absence: the facts read is held until release
			}
			release <- struct{}{}
		}
		select {
		case <-forwarded:
		case <-time.After(watchdogWait):
			t.Fatalf("STUCK: %s was never forwarded", c.method)
		}
		if n, want := reads.Load()-before, map[bool]int32{false: 0, true: 1}[c.refreshes]; n != want {
			t.Errorf("%s read the facts %d times, want %d", c.method, n, want)
		}
	}
}

// Scenario (#4448): a refresh asked while the Outpost is busy elsewhere (here: telling Core) is not lost when the asker stops
// waiting: the facts are read once the Outpost is free.
func TestARefreshThatTimedOutIsStillRead(t *testing.T) {
	var reads atomic.Int32
	busy, free := make(chan struct{}), make(chan struct{})
	var once sync.Once // Core is told of the change once; any later notice passes through
	reply := atomic.Value{}
	reply.Store(factsReply(""))
	src := newPlatformSource(func() ([]byte, error) { reads.Add(1); return []byte(reply.Load().(string)), nil },
		func() bool { once.Do(func() { close(busy); <-free }); return true }, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready
	reply.Store(strings.Replace(factsReply(""), "192.168.1.10", "192.168.1.11", 1))
	src.refresh(ctx) // the change: run now tells Core, and stays busy until free
	<-busy
	short, stop := context.WithTimeout(ctx, 10*time.Millisecond)
	src.refresh(short)
	stop()
	n := reads.Load()
	close(free)
	waitUntil(t, func() bool { return reads.Load() == n+1 })
}

// Scenario (#4448): a first pass that does not end fails Core's request after firstPassWait instead of holding it; Core asks again.
func TestThePlatformRequestFailsWhileTheFirstPassHangs(t *testing.T) {
	src := newPlatformSource(nil, nil, t.Logf) // never run: no first pass
	src.firstPassWait = 10 * time.Millisecond
	_, err := askPlatform(t, src)
	if err == nil || !strings.Contains(err.Error(), "the platform has not been read yet") {
		t.Errorf("the platform request = %v, want it failed", err)
	}
}

// Scenario (#4448): the Outpost tells the running Core PlatformChanged through Core's API, as its own uid.
func TestPlatformChangedReachesCoresAPI(t *testing.T) {
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mine.Close() })
	ln, err := link.Listen(theirs, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Method + " " + r.URL.Path
		_, _ = w.Write([]byte("{}"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	s := &supervisor{logf: t.Logf}
	if !(&supervisor{logf: t.Logf}).platformChanged() { // no Core running: nothing to tell
		t.Error("with no Core running, the change counts as untold")
	}
	s.link.Store(mine)
	if !s.platformChanged() {
		t.Error("Core answered, yet the change counts as untold")
	}
	select {
	case call := <-got:
		if call != "POST /v1/PlatformChanged" {
			t.Errorf("Core was called %q, want POST /v1/PlatformChanged", call)
		}
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: Core was never told")
	}
}

// Scenario (#4448): before the first pass a refresh does not wait for a read: Core reads no document yet.
func TestARefreshBeforeTheFirstPassDoesNotWait(t *testing.T) {
	src := newPlatformSource(nil, nil, t.Logf) // never run: no first pass
	returned := make(chan struct{})
	go func() { src.refresh(context.Background()); close(returned) }()
	select {
	case <-returned:
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: a refresh before the first pass waited for a read")
	}
}

// Scenario (#4448): a Core that answers PlatformChanged with 404 hosts no pfB-DNS, so the change counts as told; any other
// failure status counts as untold, and is told again later.
func TestACoreWithoutPfbDNSCountsAsTold(t *testing.T) {
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mine.Close() })
	ln, err := link.Listen(theirs, nil)
	if err != nil {
		t.Fatal(err)
	}
	var status atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	s := &supervisor{logf: t.Logf}
	s.link.Store(mine)
	for _, c := range []struct {
		status int32
		told   bool
	}{{http.StatusNotFound, true}, {http.StatusInternalServerError, false}} {
		status.Store(c.status)
		if got := s.platformChanged(); got != c.told {
			t.Errorf("Core answering %d: told = %t, want %t", c.status, got, c.told)
		}
	}
}
