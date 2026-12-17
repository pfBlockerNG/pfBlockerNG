//go:build linux

package main

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// BenchmarkRefillOfAMillion measures nft refilling a set of 1,000,000 addresses: from empty, then over a full set with
// another million. It reports each refill's time and nft's peak memory. bench_refill.sh runs it as root in a network
// namespace of its own; it is no gate.
func BenchmarkRefillOfAMillion(b *testing.B) {
	if os.Geteuid() != 0 || !inOwnNetns() {
		b.Skip("bench_refill.sh runs this as root in a network namespace of its own")
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		b.Fatal(err) // bench_refill.sh asks for a measurement: a run without nft must not pass as one
	}
	if out, err := nftInput(nftPath, "table inet andaru {\n\tset pfB_B_v4 { type ipv4_addr; flags interval; auto-merge; }\n}\n"); err != nil {
		b.Fatalf("%v: %s", err, out)
	}
	body := func(offset int) []byte { // a million hosts, none adjacent to another, so auto-merge leaves each alone
		var w bytes.Buffer
		for i := range 1_000_000 {
			n := 10<<24 + 2*i + offset
			w.WriteString(netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}).String())
			w.WriteByte('\n')
		}
		return w.Bytes()
	}
	dir := b.TempDir()
	for range b.N {
		b.StopTimer() // each iteration starts from an empty set, as its first step's name says
		if out, err := nftInput(nftPath, "flush set inet andaru pfB_B_v4\n"); err != nil {
			b.Fatalf("%v: %s", err, out)
		}
		b.StartTimer()
		for _, step := range []struct {
			name string
			body []byte
		}{{"empty-to-1M", body(0)}, {"1M-to-1M", body(1)}} {
			start := time.Now()
			cmd := exec.Command(nftPath, "-f", "-")
			cmd.Stdin = bytes.NewReader(script("inet andaru", "pfB_B_v4", step.body))
			if out, err := cmd.CombinedOutput(); err != nil {
				b.Fatalf("%s: %v: %s", step.name, err, out)
			}
			if err := writeSet(dir, "pfB_B_v4", step.body); err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(time.Since(start).Seconds(), step.name+"-s")
			b.ReportMetric(float64(cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss)/1024, step.name+"-nft-peak-MiB")
		}
	}
}
