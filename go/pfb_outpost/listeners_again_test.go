package main

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// GIVEN a SPOA address another program holds, or settings that cannot be read WHEN Core asks for its listener again and again, as it does
// until it has one THEN the Outpost logs the cause once, and once more when it comes back after it was gone (#4391).
func TestTheOutpostLogsAFailedSPOAListenerOnceWhileCoreAsksAgain(t *testing.T) {
	for _, c := range []struct {
		name, line string
		set        func(p *fakePlatform, taken string, failing bool)
	}{
		{"the address is taken", "SPOA: ", func(p *fakePlatform, taken string, failing bool) {
			p.spoa = ""
			if failing {
				p.spoa = taken
			}
		}},
		{"unreadable settings", "the listeners could not be read: ", func(p *fakePlatform, _ string, failing bool) { p.fail = failing }},
	} {
		t.Run(c.name, func(t *testing.T) {
			other, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			p := &fakePlatform{mode: "unbound", port: freePort(t)}
			l := newTestListeners(t, p)
			logged := 0
			l.logf = func(format string, a ...any) {
				if strings.HasPrefix(fmt.Sprintf(format, a...), c.line) {
					logged++
				}
			}
			ask := func(failing bool) link.Bound {
				p.mu.Lock()
				c.set(p, other.Addr().String(), failing)
				p.mu.Unlock()
				b, files, _ := l.ask(link.Listeners)
				held(t, b, files)
				return b
			}
			for range 3 {
				if b := ask(true); len(b.Refused) == 0 && b.Err == "" {
					t.Fatalf("the answer %+v says nothing of the failure", b)
				}
			}
			if logged != 1 {
				t.Errorf("logged %d times over 3 requests, want once", logged)
			}
			ask(false)
			ask(true)
			if logged != 2 {
				t.Errorf("logged %d times once the cause came back, want twice", logged)
			}
		})
	}
}
