package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/boundary"
)

// modules are the owner-approved modules the nftables Outpost links, tests included: golang.org/x/sys; github.com/zeebo/xxh3, the
// xxh128 of Core's resource digests; and for the refills (#5115) github.com/google/nftables, at a pinned pseudo-version, with what it
// needs: mdlayher's netlink and socket, and golang.org/x/net (its bpf package) and x/sync. The nftables ones are approved for this
// Outpost alone, so boundary.AllowedModules does not have them.
var modules = []string{"golang.org/x/sys", "github.com/zeebo/xxh3", "github.com/google/nftables", "github.com/mdlayher/netlink",
	"github.com/mdlayher/socket", "golang.org/x/net", "golang.org/x/sync"}

// The nftables Outpost holds CAP_NET_ADMIN: it links only the shared packages of go/go.mod it needs, and no other module.
func TestTheNftOutpostLinksOnlyItsApprovedModules(t *testing.T) {
	own := []string{boundary.OwnModule + "/pfb_nft_outpost", boundary.OwnModule + "/internal/link", boundary.OwnModule + "/internal/peercred",
		boundary.OwnModule + "/internal/turn", boundary.OwnModule + "/internal/boundary",
		boundary.OwnModule + "/internal/firewall", boundary.OwnModule + "/internal/eventsend", boundary.OwnModule + "/internal/localfeed",
		boundary.OwnModule + "/internal/neighbours",
		boundary.OwnModule + "/pfb_core/update/apply"} // the apply contract's bounds, aliases and types: the standard library only
	for goos, deps := range boundary.ListDeps(t, true) {
		if !slices.Contains(deps, boundary.OwnModule+"\t"+boundary.OwnModule+"/pfb_nft_outpost") {
			t.Fatalf("go list -deps (GOOS=%q) did not list pfb_nft_outpost: the rule checked nothing", goos)
		}
		for _, v := range boundary.Violations("the nftables Outpost", deps, own, modules) {
			t.Error(v)
		}
	}
}
