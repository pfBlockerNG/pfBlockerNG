#!/bin/sh
# Measures one refill of a 1,000,000-address nftables set as the Outpost runs it (write the set file, then one
# `nft -f -` of flush and add element): the time of each refill and nft's peak memory. Not a gate.
#
# Usage: sh go/pfb_nft_outpost/bench_refill.sh
# It builds the test binary as the calling user, then runs it as root (through sudo unless already root) in a network
# namespace of its own (unshare -n), so the host's nftables are not touched. It needs go, nft, unshare and sudo.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/nft-bench.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
go test -c -o "$tmp/nft.test" .
root=
[ "$(id -u)" -eq 0 ] || root=sudo
$root unshare -n "$tmp/nft.test" -test.run '^$' -test.bench '^BenchmarkRefillOfAMillion$' -test.benchtime 1x
