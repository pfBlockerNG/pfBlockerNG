package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/boundary"
)

// The Outpost runs as root (#4303): it links the shared packages of go/go.mod it needs and, like Core, only the
// owner-approved modules (boundary.AllowedModules).
func TestTheOutpostLinksOnlyApprovedModules(t *testing.T) {
	own := []string{boundary.OwnModule + "/pfb_outpost", boundary.OwnModule + "/internal/link", boundary.OwnModule + "/internal/dnslisten",
		boundary.OwnModule + "/internal/peercred", boundary.OwnModule + "/internal/unixsock", boundary.OwnModule + "/internal/boundary",
		boundary.OwnModule + "/internal/platform", boundary.OwnModule + "/internal/kea", boundary.OwnModule + "/internal/unboundacl",
		boundary.OwnModule + "/internal/hookfile", boundary.OwnModule + "/internal/firewall", boundary.OwnModule + "/internal/eventsend",
		boundary.OwnModule + "/internal/turn", boundary.OwnModule + "/internal/localfeed", boundary.OwnModule + "/internal/account",
		boundary.OwnModule + "/internal/neighbours", boundary.OwnModule + "/internal/pfnl", boundary.OwnModule + "/internal/pfread",
		boundary.OwnModule + "/fwsim"}
	for goos, deps := range boundary.ListDeps(t, true) {
		if !slices.Contains(deps, boundary.OwnModule+"\t"+boundary.OwnModule+"/pfb_outpost") {
			t.Fatalf("go list -deps (GOOS=%q) did not list pfb_outpost: the rule checked nothing", goos)
		}
		for _, v := range boundary.Violations("the Outpost", deps, own, boundary.AllowedModules) {
			t.Error(v)
		}
	}
}
