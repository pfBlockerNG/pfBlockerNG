package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const (
	movedConf   = "server:\nport: 53\nserver:\n# pfBlockerNG DNS proxy\n# takeover {\"port\":\"5353\"}\nport: 5354\n# end pfBlockerNG DNS proxy\n"
	unmovedConf = "server:\nport: 53\ninterface-automatic: yes\n"
	// the admin pasted the clause's first line into Custom Options: the hook leaves such a Resolver on its port
	pastedConf = "server:\nport: 53\nserver:\n# pfBlockerNG DNS proxy\n"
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
	for _, c := range []struct{ name, mode, up, again, conf string }{
		{"unbound mode serving", "unbound", "move:bound", "move:bound", unmovedConf},
		{"standalone serving", "standalone", "stop:bound", "stop:bound", unmovedConf},
		{"held while nothing serves", "unbound", "move:bound", "start:free", unmovedConf},
		{"the clause's first line pasted", "unbound", "move:bound", "move:bound", pastedConf},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &fakePlatform{mode: c.mode, port: freeport.Get(t), keep: true}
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

			write(c.conf)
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
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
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
			p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
			l := newTestListeners(t, p)
			confOf(t, l, c.conf)

			askHeld(t, l, link.Listeners)

			if got := p.unboundCalls(); !slices.Equal(got, c.want) {
				t.Errorf("Unbound calls %v, want %v", got, c.want)
			}
		})
	}
}

// Scenario (#4672): the settings job fails once while pfSense's regeneration has Unbound on its port. The same unbound.conf is asked about
// again, as no other regeneration may come.
func TestAFailedRetakeIsAskedAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), keep: true}
	l := newTestListeners(t, p)
	write := confOf(t, l, movedConf)
	askHeld(t, l, link.ListenersUp)
	askHeld(t, l, link.ListenersDown)
	before := len(p.unboundCalls())

	p.noStart = 1
	write(unmovedConf)
	for range 4 {
		l.recheck()
	}

	if got := p.unboundCalls()[before:]; !slices.Equal(got, []string{"start:free", "start:free"}) {
		t.Errorf("Unbound calls %v, want the failed start and one more", got)
	}
}

// Scenario (#4672): the move was refused, so Unbound was given back; the admin corrects the Resolver, which the hook then moves, and turns
// pfB-DNS off before Core asked again. The Outpost sees in unbound.conf that Unbound is aside and gives it back.
func TestAnUnboundTheHookMovedAfterARefusalIsGivenBack(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), noMove: "the Custom Options hold a port: line"}
	l := newTestListeners(t, p)
	write := confOf(t, l, unmovedConf)
	askHeld(t, l, link.ListenersUp)

	write(movedConf)
	askHeld(t, l, link.ListenersDown)

	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free", "start:free"}) {
		t.Errorf("Unbound calls %v, want it given back once more", got)
	}
}

// Scenario (#4986): a job is judged for safe mode while Unbound is being moved, which can take half a minute: it does not wait for it.
func TestAJobIsNotHeldUpByAnUnboundMove(t *testing.T) {
	l := newTestListeners(t, &fakePlatform{mode: "unbound", port: freeport.Get(t)})
	l.mu.Lock() // as run() holds it over the settings job
	defer l.mu.Unlock()
	done := make(chan bool, 1)
	go func() { done <- l.inSafeMode() }()
	select {
	case safe := <-done:
		if safe {
			t.Error("in safe mode, want not")
		}
	case <-time.After(5 * time.Second):
		t.Error("the safe-mode check waits for the listeners")
	}
}

// Scenario (#4672): pfB-DNS is turned off and the settings job fails once while Unbound is still moved. Nothing answers port 53 then, and
// no regeneration may come, so the start is asked again by itself.
func TestAFailedGiveBackIsAskedAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := newTestListeners(t, p)
	confOf(t, l, movedConf)
	askHeld(t, l, link.ListenersUp)

	p.noStart = 1
	askHeld(t, l, link.ListenersDown)
	for range 4 {
		l.recheck()
	}

	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free", "start:free"}) {
		t.Errorf("Unbound calls %v, want the failed start and one more", got)
	}
}

// Scenario (#4672): a start fails as Core exits, and the next Core serves before the retry is due: that takeover settles it, and nothing is
// asked again.
func TestATakeoverSettlesAFailedStart(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), keep: true}
	l := newTestListeners(t, p)
	confOf(t, l, movedConf)
	askHeld(t, l, link.ListenersUp)
	p.noStart = 1
	askHeld(t, l, link.ListenersDown)

	askHeld(t, l, link.ListenersUp)
	for range 4 {
		l.recheck()
	}

	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free", "move:bound"}) {
		t.Errorf("Unbound calls %v, want nothing after the second takeover", got)
	}
}

// Scenario (#4672): the hook cannot be named while pfSense does not take the configuration write, so the move and the return are both refused, and
// Unbound answers meanwhile. The Outpost asks for the move again by itself, and serves.
func TestAMoveRefusedForTheMomentIsAskedAgain(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), noMove: "the hook is not named yet", noStart: 1}
	l := newTestListeners(t, p)
	confOf(t, l, unmovedConf)
	askHeld(t, l, link.ListenersUp)

	p.noMove = ""
	l.recheck()

	if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free", "move:free"}) {
		t.Errorf("Unbound calls %v, want the move asked again", got)
	}
}
