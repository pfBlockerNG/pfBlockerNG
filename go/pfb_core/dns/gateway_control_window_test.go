package dns

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// controlRig is an applyRig over the real decider with DNSBL Control on; atReady runs as a boot ends, before the Gateway serves it.
func controlRig(t *testing.T, atReady func(r *applyRig)) *applyRig {
	t.Helper()
	dir := t.TempDir()
	writeModuleDir(t, dir)
	r := newApplyRig(t)
	r.g.paths.StatsDir = dir
	dns, policy := coretest.Settings()
	dns["control"] = true
	r.g.settings = func() (map[string]any, map[string]any) { return dns, policy }
	r.g.seams.open = func(opts decider.Options) (frontend, error) {
		opts.Snapshot, opts.DNS, opts.Policy = dir+"/dnsbl.snapshot", dns, policy
		return openDecider(opts)
	}
	logf := r.g.logf
	r.g.logf = func(format string, args ...any) {
		if strings.HasPrefix(format, "ready upstream") { // the last step of a boot
			atReady(r)
		}
		logf(format, args...)
	}
	return r
}

// Scenario (#4584): settings saved as a boot ends reach the decider that DNSBL Control commands already go to.
// Given DNSBL Control on, and a decider that has booted and is about to be served,
// When DNSBL Control is turned off at that moment,
// Then a command is refused once pfB-DNS serves.
func TestASaveAsTheBootEndsReachesTheDeciderCommandsGoTo(t *testing.T) {
	saved := make(chan error, 1)
	r := controlRig(t, func(r *applyRig) {
		off, offPolicy := coretest.Settings()
		served, err := r.g.SetSettings(off, offPolicy)
		if err == nil && !served {
			err = errors.New("no decider took the settings")
		}
		saved <- err
	})
	r.g.Apply(testConfig(newFakeUpstream(t).addr))
	select {
	case err := <-saved:
		if err != nil {
			t.Errorf("the save: %v", err)
		}
	case <-time.After(watchdog):
		t.Fatalf("STUCK/ENVIRONMENT: the boot did not end within the %s watchdog\n%s", watchdog, r.logs.text())
	}
	within(t, "serving", r.g.Serving)
	if applied, live, msg, err := r.g.Control("disable"); applied || !live || !errors.Is(err, decider.ErrControlOff) {
		t.Errorf("disable = (%t, live %t, %q, %v), want it refused: DNSBL Control is off", applied, live, msg, err)
	}
}

// Scenario (#4584): a command after a boot that was no longer wanted is held.
// Given a decider that has booted, and pfB-DNS turned off before it is served,
// When a command is sent once pfB-DNS has stopped,
// Then it is accepted and not live.
func TestACommandAfterABootThatWasNoLongerWantedIsHeld(t *testing.T) {
	booted := make(chan struct{})
	r := controlRig(t, func(r *applyRig) {
		r.g.Apply(nil)
		close(booted)
	})
	r.g.Apply(testConfig(newFakeUpstream(t).addr))
	select {
	case <-booted:
	case <-time.After(watchdog):
		t.Fatalf("STUCK/ENVIRONMENT: the boot did not end within the %s watchdog\n%s", watchdog, r.logs.text())
	}
	within(t, "the stop", func() bool {
		st, err := r.g.Status()
		return err == nil && st.Outcome.State == "stopped"
	})
	if applied, live, msg, err := r.g.Control("disable"); !applied || live || err != nil {
		t.Errorf("disable = (%t, live %t, %q, %v), want it held", applied, live, msg, err)
	}
}
