package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/boundary"
)

// The CrowdSec bouncer's dependency rule (#4069): its code links the standard library, its own packages and
// github.com/gaissmai/bart (the SPOA LPM, #4309), nothing else. Its own go.mod held it to that until #4303 put it in
// go/go.mod beside pfB-DNS and Core; this test holds it now. The rule stands until slice C of #4303 folds the bouncer
// into Core, whose boundary test then holds that code to Core's list.
const crowdsecPackages = boundary.OwnModule + "/pfb_crowdsec"

var crowdsecModules = []string{"github.com/gaissmai/bart"}

func TestCrowdSecLinksOnlyItsOwnPackagesAndBart(t *testing.T) {
	for goos, deps := range boundary.ListDeps(t, false) { // non-test code: what the binary ships
		if !slices.Contains(deps, boundary.OwnModule+"\t"+crowdsecPackages) {
			t.Fatalf("go list -deps (GOOS=%q) did not list %s: the dependency rule checked nothing", goos, crowdsecPackages)
		}
		for _, v := range boundary.Violations("pfb_crowdsec", deps, []string{crowdsecPackages}, crowdsecModules) {
			t.Error(v)
		}
	}
}
