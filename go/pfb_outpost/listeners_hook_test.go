package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const (
	movedConf   = "server:\nport: 53\nserver:\n# pfBlockerNG DNS proxy\nport: 5354\n# end pfBlockerNG DNS proxy\n"
	unmovedConf = "server:\nport: 53\ninterface-automatic: yes\n"
)

// confOf gives l an unbound.conf to follow, and a function that replaces it as pfSense's regeneration does.
func confOf(t *testing.T, l *listeners, text string) func(string) {
	t.Helper()
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(text)
	l.follow(conf)
	return write
}

// Scenario (#4303, #4672): pfSense require_once's the Resolver hook, so only the first services_unbound_configure() of a PHP process runs
// it: rc.linkup, an interface apply and pfB-DNS's VIP apply regenerate more than once, and the later regeneration gives Unbound the
// wildcard :53 and :853. While the Outpost has Unbound, serving or not, an unbound.conf that lost the clause has it take Unbound aside
// again, once for each regeneration, by a regeneration in a process of its own; one with the clause is left alone.
func TestAnUnboundConfPfSenseRegeneratedWithoutTheClauseIsTakenAsideAgain(t *testing.T) {
	for _, c := range []struct{ name, mode, up, again string }{
		{"unbound mode serving", "unbound", "move:bound", "move:bound"},
		{"standalone serving", "standalone", "stop:bound", "stop:bound"},
		{"held while nothing serves", "unbound", "move:bound", "start:free"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &fakePlatform{mode: c.mode, port: freePort(t), keep: true}
			l := newTestListeners(t, p)
			write := confOf(t, l, movedConf)
			want := []string{c.up}
			askHeld(t, l, link.ListenersUp)
			if c.again == "start:free" {
				askHeld(t, l, link.ListenersDown)
				want = append(want, "start:free")
			}

			write(movedConf + "# regenerated with the hook\n")
			l.recheck()
			if got := p.unboundCalls(); !slices.Equal(got, want) {
				t.Fatalf("a moved unbound.conf: Unbound calls %v, want %v", got, want)
			}

			write(unmovedConf)
			l.recheck()
			l.recheck()
			if got := p.unboundCalls(); !slices.Equal(got, append(want, c.again)) {
				t.Errorf("an unmoved unbound.conf: Unbound calls %v, want one %s more than %v", got, c.again, want)
			}
		})
	}
}

// Scenario: Unbound was given back (pfB-DNS off, or a Resolver the move refuses): pfSense regenerates it as config.xml has it, and the
// Outpost leaves it alone.
func TestAnUnboundGivenBackIsNotTakenAsideAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	write := confOf(t, l, movedConf)
	askHeld(t, l, link.ListenersUp)
	askHeld(t, l, link.ListenersDown)

	write(unmovedConf)
	l.recheck()

	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free"}) {
		t.Errorf("Unbound calls %v, want none after Unbound was given back", got)
	}
}

// Scenario (#4672): the box boots with Unbound moved by the hook, before any Outpost ran, and pfB-DNS is turned off before Core ever
// served. A new Outpost knows from unbound.conf that Unbound is aside and gives it back; with Unbound on its port it touches nothing.
func TestANewOutpostGivesBackAnUnboundTheHookMovedAtBoot(t *testing.T) {
	for _, c := range []struct {
		name, conf string
		want       []string
	}{
		{"moved", movedConf, []string{"start:free"}},
		{"on its port", unmovedConf, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &fakePlatform{mode: "unbound", port: freePort(t)}
			l := newTestListeners(t, p)
			confOf(t, l, c.conf)

			askHeld(t, l, link.Listeners)

			if got := p.unboundCalls(); !slices.Equal(got, c.want) {
				t.Errorf("Unbound calls %v, want %v", got, c.want)
			}
		})
	}
}
