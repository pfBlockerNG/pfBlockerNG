package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
			b, files, _ := l.ask(link.ListenersUp)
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

// Scenario (#4986): pfB-DNS is turned off, or the next Core says that it does not serve, after Core exited. The sockets kept for it go,
// and Unbound gets its port back. Settings that cannot be read decide nothing.
func TestTheSocketsKeptForTheNextCoreGoOncePfbDNSNoLongerServes(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*listeners, *fakePlatform)
		gone bool
	}{
		{"pfB-DNS off", func(l *listeners, p *fakePlatform) { p.set(func(p *fakePlatform) { p.back = true }); l.reconcile() }, true},
		{"the next Core does not serve", func(l *listeners, _ *fakePlatform) { askHeld(t, l, link.ListenersDown) }, true},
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
	p.set(func(p *fakePlatform) { p.back = true })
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
