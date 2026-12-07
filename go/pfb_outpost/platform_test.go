package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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
 "kea":{"socket4":"` + kea4 + `","socket6":"","file4":"","file6":""}}}`
}

// askPlatform serves src's platform requests on a link as the Outpost does and asks for the document from Core's end.
func askPlatform(t *testing.T, src *platformSource) (platform.Document, error) {
	t.Helper()
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	go serveJobs(mine, t.TempDir(), "", nil, src, t.Logf)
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
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply), nil }, func() {})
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

// Scenario (#4448): facts the settings job cannot give fail each section they make, with the reason; the Kea paths last read stay.
func TestFactsThatCannotBeReadFailTheirSections(t *testing.T) {
	fail := false
	src := newPlatformSource(func() ([]byte, error) {
		if fail {
			return nil, errors.New("the settings job exited 1")
		}
		return []byte(factsReply("/run/kea4.sock")), nil
	}, func() {})
	src.readFacts()
	fail = true
	if !src.readFacts() {
		t.Error("facts that fail did not change the document")
	}
	dns := src.doc.DNS
	for name, s := range map[string]platform.Section{"interfaces": dns.Interfaces.Section, "resolver": dns.Resolver.Section,
		"system": dns.System.Section, "overrides": dns.Overrides.Section, "dhcp.static": dns.DHCP.Static.Section} {
		if s.State != platform.Failed || s.Reason != "the settings job exited 1" {
			t.Errorf("%s = %+v, want failed with the settings job's reason", name, s)
		}
	}
	if src.kea[0].Socket != "/run/kea4.sock" {
		t.Errorf("Kea's IPv4 socket = %q after a failed read, want the last one read", src.kea[0].Socket)
	}
	if src.readFacts() {
		t.Error("the same failure again counted as a change")
	}
}

// Scenario (#4448): a refresh (PHP told Core the settings or the platform changed) reads the facts again, and Core is told only
// once the document changed; the same facts again tell it nothing.
func TestARefreshTellsCoreOnlyWhenTheDocumentChanged(t *testing.T) {
	var reads atomic.Int32
	reply := atomic.Value{}
	reply.Store(factsReply(""))
	told := make(chan struct{}, 4)
	src := newPlatformSource(func() ([]byte, error) { reads.Add(1); return []byte(reply.Load().(string)), nil },
		func() { told <- struct{}{} })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready

	src.refresh()
	waitUntil(t, func() bool { return reads.Load() == 2 })
	reply.Store(strings.Replace(factsReply(""), "192.168.1.10", "192.168.1.11", 1))
	src.refresh()
	select {
	case <-told:
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: a changed host override was never told to Core")
	}
	if n := reads.Load(); n != 3 {
		t.Errorf("the facts were read %d times, want 3 (first pass and two refreshes)", n)
	}
	select {
	case <-told:
		t.Error("Core was told twice: the unchanged refresh counted as a change")
	default:
	}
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
	go serveJobs(mine, t.TempDir(), "", nil, newPlatformSource(nil, nil), t.Logf)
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

// Scenario (#4448): SettingsChanged and PlatformChanged from PHP have the Outpost read the facts again; another method does not.
func TestPHPsSettingsAndPlatformNoticesRefreshTheFacts(t *testing.T) {
	src := newPlatformSource(nil, nil)
	s := &supervisor{platform: src, logf: t.Logf}
	h := s.proxy()
	for _, c := range []struct {
		method string
		kicks  bool
	}{{"GetDNSStatus", false}, {"SettingsChanged", true}, {"PlatformChanged", true}} {
		func() {
			defer func() { _ = recover() }() // Core is down: the proxy aborts the request
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/"+c.method, strings.NewReader("{}")))
		}()
		select {
		case <-src.kick:
			if !c.kicks {
				t.Errorf("%s refreshed the facts", c.method)
			}
		default:
			if c.kicks {
				t.Errorf("%s did not refresh the facts", c.method)
			}
		}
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
	(&supervisor{logf: t.Logf}).platformChanged() // no Core running: nothing to tell
	s.link.Store(mine)
	s.platformChanged()
	select {
	case call := <-got:
		if call != "POST /v1/PlatformChanged" {
			t.Errorf("Core was called %q, want POST /v1/PlatformChanged", call)
		}
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: Core was never told")
	}
}
