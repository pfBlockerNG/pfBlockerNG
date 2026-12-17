//go:build !linux

package main

import (
	"fmt"
	"os"
)

// main refuses to run: nftables exists on Linux only. The file keeps `go build ./...` building for FreeBSD.
func main() {
	fmt.Fprintln(os.Stderr, "pfb_nft_outpost: nftables runs on Linux only")
	os.Exit(2)
}
