package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// servedThenGone is an Outpost whose Core served p's plain DNS and then exited.
func servedThenGone(t *testing.T, p *fakePlatform) *listeners {
	t.Helper()
	l := newTestListeners(t, p)
	askHeld(t, l, link.ListenersUp)
	l.coreGone()
	return l
}

// Scenario (#4986): Core exits while pfB-DNS serves. The Outpost keeps the DNS sockets and leaves Unbound aside, so a query sent
// meanwhile waits; the next Core gets the same sockets, with that query on them.
func TestAQuerySentWhileCoreIsGoneReachesTheNextCore(t *testing.T) {
	for mode, took := range map[string]string{"standalone": "stop:bound", "unbound": "move:bound"} {
		t.Run(mode, func(t *testing.T) {
			p := &fakePlatform{mode: mode, port: freeport.Get(t)}
			l := servedThenGone(t, p)
			if got := p.unboundCalls(); !slices.Equal(got, []string{took}) {
				t.Errorf("Unbound calls %v after Core's exit, want the takeover's alone", got)
			}
			addr := fmt.Sprintf("127.0.0.1:%d", p.port)
			client, err := net.Dial("udp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.Write([]byte("query")); err != nil {
				t.Fatal(err)
			}
			askHeld(t, l, link.Listeners) // what a new Core asks first, for its SPOA listener
			if got := p.unboundCalls(); !slices.Equal(got, []string{took}) {
				t.Errorf("Unbound calls %v after a new Core's first request, want none before its gateway serves", got)
			}
			b, files := l.ask(link.ListenersUp)
			defer closeAll(files)
			i := slices.Index(b.Sockets, link.Socket{Kind: "udp", Addr: addr})
			if i < 0 {
				t.Fatalf("the next Core got %+v, want plain DNS among them", b.Sockets)
			}
			c, err := net.FilePacketConn(files[i])
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 16)
			if n, _, err := c.ReadFrom(buf); err != nil || string(buf[:n]) != "query" {
				t.Errorf("the next Core read %q, %v; want the query sent while no Core ran", buf[:n], err)
			}
		})
	}
}

// Scenario (#4986): a Core exits while its Up is answered, the first Core or one that got a predecessor's sockets. The sockets wait for
// the next Core all the same.
func TestTheSocketsOfAnUpThatCoreDidNotLiveToReceiveWaitForTheNextCore(t *testing.T) {
	for _, predecessor := range []bool{false, true} {
		t.Run(fmt.Sprintf("predecessor=%t", predecessor), func(t *testing.T) {
			p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}
			l := newTestListeners(t, p)
			if predecessor {
				askHeld(t, l, link.ListenersUp)
				l.coreGone()
			}
			ctrl, core, err := link.Pair()
			if err != nil {
				t.Fatal(err)
			}
			_ = core.Close()
			answerListeners(link.Job{Name: link.ListenersUp}, ctrl, nil, l, t.Logf)
			l.coreGone()
			if got := p.unboundCalls(); slices.Contains(got, "start:free") || slices.Contains(got, "start:bound") {
				t.Errorf("Unbound calls %v, want no start", got)
			}
			if portFree(t, p.port) {
				t.Error("plain DNS was closed, want it held for the next Core")
			}
		})
	}
}

// Scenario (#4986): pfB-DNS is turned off, or the next Core says that it does not serve, after Core exited. The sockets kept for it go,
// and Unbound gets its port back. Settings that cannot be read decide nothing.
func TestTheSocketsKeptForTheNextCoreGoOncePfbDNSNoLongerServes(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*listeners, *fakePlatform)
		gone bool
	}{
		{"pfB-DNS off", func(l *listeners, p *fakePlatform) { p.set(func(p *fakePlatform) { p.off = "pfbDns" }); l.reconcile() }, true},
		{"pfBlockerNG off", func(l *listeners, p *fakePlatform) { p.set(func(p *fakePlatform) { p.off = "enabled" }); l.reconcile() }, true},
		{"the Resolver off", func(l *listeners, p *fakePlatform) { p.set(func(p *fakePlatform) { p.back = true }); l.reconcile() }, true},
		{"the next Core does not serve", func(l *listeners, _ *fakePlatform) { _, files := l.ask(link.ListenersDown); closeAll(files) }, true},
		{"the Outpost stops", func(l *listeners, _ *fakePlatform) { l.stop() }, true},
		{"settings unreadable", func(l *listeners, p *fakePlatform) { p.set(func(p *fakePlatform) { p.fail = true }); l.reconcile() }, false},
		{"the next Core exits too", func(l *listeners, _ *fakePlatform) { l.coreGone() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
			l := servedThenGone(t, p)
			tc.end(l, p)
			want := []string{"move:bound"}
			if tc.gone {
				want = append(want, "start:free")
			}
			if got := p.unboundCalls(); !slices.Equal(got, want) {
				t.Errorf("Unbound calls %v, want %v", got, want)
			}
			if got := portFree(t, p.port); got != tc.gone {
				t.Errorf("port free: %t, want %t", got, tc.gone)
			}
		})
	}
}

// Scenario (#4986): with Core gone, a page turns pfB-DNS off and tells Core. The Outpost has closed the sockets it kept, and given
// Unbound back, by the time the page learns that no Core answers: the page then starts Unbound itself, which needs the port.
func TestTurningPfbDNSOffWhileCoreIsGoneFreesThePortBeforeThePageGoesOn(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := servedThenGone(t, p)
	s := &supervisor{logf: t.Logf, listeners: l, platform: newPlatformSource(func() ([]byte, error) { return nil, io.EOF }, func() bool { return true }, t.Logf)}
	srv := httptest.NewServer(s.proxy())
	defer srv.Close()
	p.set(func(p *fakePlatform) { p.off = "pfbDns" })
	if portFree(t, p.port) {
		t.Fatal("premise: the port is held for the next Core")
	}
	if resp, err := http.Post(srv.URL+"/v1/SettingsChanged", "application/json", strings.NewReader("{}")); err == nil {
		resp.Body.Close()
		t.Errorf("SettingsChanged with no Core answered %s, want no answer", resp.Status)
	}
	if !portFree(t, p.port) {
		t.Error("the port is still held once the page was answered")
	}
}

// Scenario (#4986): pfSense regenerates unbound.conf without pfB-DNS's clause while no Core runs. Unbound is moved aside again, and
// the sockets stay.
func TestAnUnboundRegeneratedWhileCoreIsGoneIsTakenAsideAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := servedThenGone(t, p)
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	if err := replaceFile(conf, []byte("server:\n")); err != nil {
		t.Fatal(err)
	}
	l.follow(conf)
	l.recheck()
	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "move:bound"}) {
		t.Errorf("Unbound calls %v, want one more move with plain DNS still bound", got)
	}
}

// Scenario (#4986): Core exits after the Outpost saw such an unbound.conf and before it moved Unbound: the move is still made, as the file
// is judged once.
func TestAMoveThatWaitsWhenCoreExitsIsMade(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := newTestListeners(t, p)
	askHeld(t, l, link.ListenersUp)
	l.mu.Lock()
	l.up = true // as recheck leaves it for the reconcile
	l.mu.Unlock()
	l.coreGone()
	l.reconcile()
	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "move:bound"}) {
		t.Errorf("Unbound calls %v, want the move that waited, with plain DNS still bound", got)
	}
}

// Scenario (#4986): pfB-DNS is off and PHP, which reached no Core, regenerated Unbound while the sockets were still kept. The Outpost
// closes them as it sees the new unbound.conf, and starts Unbound again.
func TestAnUnboundThatPHPGaveBackWhileCoreIsGoneGetsThePort(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := servedThenGone(t, p)
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	if err := replaceFile(conf, []byte("server:\n")); err != nil {
		t.Fatal(err)
	}
	p.set(func(p *fakePlatform) { p.off = "pfbDns" })
	l.follow(conf)
	l.recheck()
	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free"}) || !portFree(t, p.port) {
		t.Errorf("Unbound calls %v, want a start with the port free", got)
	}
}

// Scenario (#4986): the first of Core's exits within the crash window starts Core again at once; a later one waits.
func TestOnlyARepeatedExitWaitsBeforeCoreStartsAgain(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	c := &crashes{}
	for i, want := range []time.Duration{0, restartDelay, restartDelay} {
		c.exited(t0.Add(time.Duration(i)*time.Minute), "exit status 3")
		if got := c.delay(); got != want {
			t.Errorf("exit %d waits %v, want %v", i+1, got, want)
		}
	}
	if c.exited(t0.Add(time.Hour), "exit status 3"); c.delay() != 0 {
		t.Errorf("an exit an hour later waits %v, want none", c.delay())
	}
}

// Scenario (#4986): Core exits once. The Outpost starts it again without the delay a further exit gets, here an hour.
func TestCoreStartsAgainAtOnceAfterItsFirstExit(t *testing.T) {
	was := restartDelay
	restartDelay = time.Hour
	t.Cleanup(func() { restartDelay = was })
	for _, mode := range []string{"with every part", "for DNS only"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			core, crashFile := filepath.Join(dir, "core.sh"), filepath.Join(dir, "crashes")
			if err := os.WriteFile(core, []byte("#!/bin/sh\necho x >> "+dir+"/dnsonly\nexit 3\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if mode == "for DNS only" {
				if err := (crashes{Safe: 1}).save(crashFile); err != nil {
					t.Fatal(err)
				}
			}
			runSupervisor(t, &supervisor{core: core, crashFile: crashFile, pidfile: filepath.Join(dir, "core.pid"), logf: t.Logf,
				listeners: newTestListeners(t, &fakePlatform{mode: "unbound", port: freeport.Get(t)})})
			waitFor(t, func() bool { return len(dnsOnlyStarts(dir)) == 2 })
		})
	}
}
