package update

// The light review of 7cc5e5137..42b7ad279 (issue #4038, sub-slice 9i).

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Required fix 2: an id the apply refuses does not make every later Update run the apply.
//
// GIVEN an apply that runs and refuses ip-set/Abuse/ipv4 (it reports it failed)
// WHEN two scheduled Updates with nothing due run
// THEN neither runs the apply: the generation was requested already, and the refusal is the apply's issue.
func TestAnIDTheApplyRefusedDoesNotRunTheApplyAgain(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	// the stand-in refuses a request that does not name the id it reports failed
	script(t, filepath.Join(fx.applyDir, "apply.sh"), `req=$(cat); echo run >> '`+fx.applyDir+`/runs'
case "$req" in *'"id":"ip-set/Abuse/ipv4"'*) ;; *) exit 2 ;; esac
printf '%s\n' '{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"pfctl: table limit"}]}' >&3`)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	runs := fx.applyRuns(t)
	if runs != 1 {
		t.Fatalf("apply runs %d after the manual Update, want 1", runs)
	}
	for tick := 1; tick <= 2; tick++ {
		if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
			t.Fatalf("tick %d: %v", tick, err)
		}
	}
	if fx.applyRuns(t) != runs {
		t.Errorf("apply runs %d after two ticks, want %d", fx.applyRuns(t), runs)
	}
}

// Required fix 5: an ip Update publishes no DNSBLIP set whose list the DNSBL build never wrote.
func TestAnIPUpdateBeforeAnyDNSBLBuildPublishesNoDNSBLIP(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "ip", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	ids, err := fx.storeOf().IDs("ip-set/")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if strings.HasPrefix(id, "ip-set/DNSBLIP/") {
			t.Errorf("the store holds %s, published from no list", id)
		}
	}
}

// A damaged body of a set the last apply was requested to load does not fail a nothing-due tick: the tick reads
// generations from the store's index alone, and the next publication repairs the body.
func TestADamagedBodyDoesNotFailANothingDueTick(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	g := generation(t, fx.storeOf(), "ip-set/Abuse/ipv4").Generation
	touch(t, filepath.Join(fx.store, "ip-set~Abuse~ipv4."+strconv.FormatUint(g, 10)+".body"), "damaged\n")
	runs := fx.applyRuns(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatalf("tick = %v, want success: a damaged body is the next publication's to repair", err)
	}
	if fx.applyRuns(t) != runs {
		t.Errorf("apply runs %d, want %d: the generation was requested already", fx.applyRuns(t), runs)
	}
}
