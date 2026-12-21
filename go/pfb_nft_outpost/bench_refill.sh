#!/bin/sh
# Measures the Outpost's refill of a 1,000,000-address nftables set, and of a small set beside one, each with the set file's
# synced write: their times and the peak memory of the benchmark process, which also makes the lists. Then one kill-listed of such a set against 200,000 connections:
# its time and the peak memory of its process. Not a gate.
#
# Usage: sh go/pfb_nft_outpost/bench_refill.sh
# It builds the test binary as the calling user, then runs it as root (through sudo unless already root) in a network
# namespace of its own (unshare -n), so the host's nftables are not touched. It needs go, nft, unshare and sudo.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/nft-bench.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
go test -c -o "$tmp/nft.test" .
for bench in BenchmarkRefillOfAMillion BenchmarkRefillBesideAMillion BenchmarkKillListedOfAMillion; do
	set -- -test.run '^$' -test.bench "^$bench\$" -test.benchtime 1x
	if [ "$(id -u)" -eq 0 ]; then unshare -n "$tmp/nft.test" "$@"; else sudo unshare -n "$tmp/nft.test" "$@"; fi
done
