package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#6167): the Outpost asks whether pfSense moved Unbound aside by reading its config, before it serves anything.
//
// Given a pipe where the config should be, when the Outpost starts to follow it, then the Outpost does not wait for it and takes
// Unbound as not moved; and given the config behind a link, it is still read.
func TestAConfigThatIsAPipeDoesNotHoldTheListenersUp(t *testing.T) {
	dir := t.TempDir()
	pipe, conf, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "link")
	if err := syscall.Mkfifo(pipe, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("server:"+takeoverLine+"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(conf, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		want bool
	}{{conf, true}, {link, true}, {pipe, false}} {
		l := newListeners(dir, dir, "", t.Logf)
		done := make(chan struct{})
		go func() { defer close(done); l.follow(c.path) }()
		select {
		case <-done:
			if l.tookOver != c.want {
				t.Errorf("%s: moved aside = %v, want %v", filepath.Base(c.path), l.tookOver, c.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("STUCK: the Outpost waits for %s", filepath.Base(c.path))
		}
	}
}

// A config over the limit is not judged by the part that was read, though the hook's clause is in it.
func TestAConfigOverTheLimitDoesNotSayUnboundWasMoved(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:"+takeoverLine+"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := newListeners(dir, dir, "", t.Logf)
	l.conf = conf
	if aside, err := l.aside(); !aside {
		t.Fatalf("before-state: the clause is not found: %v", err)
	}
	if err := os.Truncate(conf, 256<<20+1); err != nil {
		t.Fatal(err)
	}
	if aside, _ := l.aside(); aside {
		t.Error("a config a byte over the limit says that Unbound was moved")
	}
}

// Scenario (#6167): the Outpost has Unbound, and its config becomes one that cannot be read.
//
// Given Unbound moved aside, when a pipe or a config over the limit takes the config's place, then the Outpost says so once and asks
// nothing of Unbound, as the settings job reads the same path; and when pfSense then writes one without the clause, it is taken aside again.
func TestAConfigThatCannotBeReadIsNotTakenForOneWithoutTheClause(t *testing.T) {
	for _, c := range []struct {
		name, says string
		replace    func(conf string) error
	}{
		{"a pipe", "not a regular file", func(conf string) error { return syscall.Mkfifo(conf, 0o644) }},
		{"over the limit, with the clause", "more than 268435456 bytes", func(conf string) error {
			if err := os.WriteFile(conf, []byte(movedConf), 0o644); err != nil {
				return err
			}
			return os.Truncate(conf, 256<<20+1)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &fakePlatform{mode: "unbound", port: freeport.Get(t), keep: true}
			l := newTestListeners(t, p)
			var log strings.Builder
			l.logf = func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) }
			confOf(t, l, movedConf)
			askHeld(t, l, link.ListenersUp)

			if err := os.Remove(l.conf); err != nil {
				t.Fatal(err)
			}
			if err := c.replace(l.conf); err != nil {
				t.Fatal(err)
			}
			l.recheck()
			l.recheck()
			if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound"}) {
				t.Errorf("Unbound calls %v, want none for a config that cannot be read", got)
			}
			if n := strings.Count(log.String(), c.says); n != 1 {
				t.Errorf("%q logged %d times, want once; log:\n%s", c.says, n, log.String())
			}

			if err := os.Remove(l.conf); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(l.conf, []byte(unmovedConf), 0o644); err != nil {
				t.Fatal(err)
			}
			l.recheck()
			if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "move:bound"}) {
				t.Errorf("a config without the clause: Unbound calls %v, want one more move", got)
			}
		})
	}
}

// An error of the open or the read itself may pass with the file unchanged, so that one config is judged again; a socket gives one.
func TestAConfigWhoseReadFailsIsJudgedAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), keep: true}
	l := newTestListeners(t, p)
	var log strings.Builder
	l.logf = func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) }
	dir, err := os.MkdirTemp("", "conf") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, []byte(movedConf), 0o644); err != nil {
		t.Fatal(err)
	}
	l.follow(conf)
	askHeld(t, l, link.ListenersUp)
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	socket, err := net.Listen("unix", conf)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	l.recheck()
	l.recheck()

	if n := strings.Count(log.String(), "cannot be read"); n != 2 {
		t.Errorf("judged %d times in two checks, want both; log:\n%s", n, log.String())
	}
	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound"}) {
		t.Errorf("Unbound calls %v, want none for a config that cannot be read", got)
	}
}
