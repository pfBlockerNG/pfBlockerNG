package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/boundary"
)

// The Outpost runs as root (#4303): it links the standard library and the few shared packages of go/go.mod it needs,
// never a third-party module.
func TestTheOutpostLinksOnlyTheStandardLibrary(t *testing.T) {
	own := []string{boundary.OwnModule + "/pfb_outpost", boundary.OwnModule + "/internal/link", boundary.OwnModule + "/internal/dnslisten",
		boundary.OwnModule + "/internal/peercred", boundary.OwnModule + "/internal/unixsock", boundary.OwnModule + "/internal/boundary"}
	for goos, deps := range boundary.ListDeps(t, true) {
		if !slices.Contains(deps, boundary.OwnModule+"\t"+boundary.OwnModule+"/pfb_outpost") {
			t.Fatalf("go list -deps (GOOS=%q) did not list pfb_outpost: the rule checked nothing", goos)
		}
		for _, v := range boundary.Violations("the Outpost", deps, own, nil) {
			t.Error(v)
		}
	}
}
