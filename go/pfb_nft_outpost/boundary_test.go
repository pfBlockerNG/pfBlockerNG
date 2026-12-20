package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/boundary"
)

// The nftables Outpost holds CAP_NET_ADMIN: it links only the shared packages of go/go.mod it needs, and no module but
// golang.org/x/sys and github.com/zeebo/xxh3, the xxh128 of Core's resource digests (an approved module, boundary.AllowedModules).
func TestTheNftOutpostLinksOnlyTheStandardLibraryXSysAndXXH3(t *testing.T) {
	own := []string{boundary.OwnModule + "/pfb_nft_outpost", boundary.OwnModule + "/internal/link", boundary.OwnModule + "/internal/peercred",
		boundary.OwnModule + "/internal/turn", boundary.OwnModule + "/internal/boundary",
		boundary.OwnModule + "/internal/firewall", boundary.OwnModule + "/internal/eventsend", boundary.OwnModule + "/internal/localfeed",
		boundary.OwnModule + "/internal/neighbours",
		boundary.OwnModule + "/pfb_core/update/apply"} // the apply contract's bounds, aliases and types: the standard library only
	for goos, deps := range boundary.ListDeps(t, true) {
		if !slices.Contains(deps, boundary.OwnModule+"\t"+boundary.OwnModule+"/pfb_nft_outpost") {
			t.Fatalf("go list -deps (GOOS=%q) did not list pfb_nft_outpost: the rule checked nothing", goos)
		}
		for _, v := range boundary.Violations("the nftables Outpost", deps, own, []string{"golang.org/x/sys", "github.com/zeebo/xxh3"}) {
			t.Error(v)
		}
	}
}
