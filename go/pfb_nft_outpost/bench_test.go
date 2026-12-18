//go:build linux

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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

// BenchmarkKillListedOfAMillion measures a kill-listed of a set of 1,000,000 addresses against 200,000 connections in the kernel's
// table, 2,000 of which it ends: its time and the process's peak memory. bench_refill.sh runs it, in a process of its own.
func BenchmarkKillListedOfAMillion(b *testing.B) {
	if os.Geteuid() != 0 || !inOwnNetns() {
		b.Skip("bench_refill.sh runs this as root in a network namespace of its own")
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		b.Fatal(err)
	}
	loopbackUp(b)
	localNetwork(b, "12.0.0.0/8")
	if out, err := nftInput(nftPath, "table inet bench {\n\tchain out { type filter hook output priority 0; ct state new accept; }\n}\n"); err != nil { // has the namespace track connections
		b.Fatalf("%v: %s", err, out)
	}
	const connections, ended = 200_000, 2_000
	s := newServer(b.TempDir(), "inet andaru", 0, nil, b.Logf)
	f, err := os.Create(filepath.Join(s.dir, "pfB_B_v4"))
	if err != nil {
		b.Fatal(err)
	}
	w := bufio.NewWriter(f)
	for i := range 1_000_000 - ended {
		n := 11<<24 + 2*i
		fmt.Fprintf(w, "%d.%d.%d.%d\n", byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	for i := range ended {
		fmt.Fprintf(w, "12.0.%d.%d\n", byte(i>>8), byte(i))
	}
	if err := w.Flush(); err != nil {
		b.Fatal(err)
	}
	_ = f.Close()
	// after the set file: the kernel drops an entry of UDP without a reply after 30 s
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer socket.Close()
	for i := range connections {
		if _, err := socket.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.IPv4(12, byte(i>>16), byte(i>>8), byte(i)), Port: 7009}); err != nil {
			b.Fatal(err)
		}
	}
	peak := func() float64 {
		var u syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return float64(u.Maxrss) / 1024
	}
	before := peak()
	b.ResetTimer()
	if n, err := s.killListed(b.Context(), []byte("set ip-set/B/ipv4\n")); err != nil || n != ended {
		b.Fatalf("kill-listed = %d, %v; want %d ended", n, err, ended)
	}
	b.StopTimer()
	b.ReportMetric(b.Elapsed().Seconds(), "s")
	b.ReportMetric(before, "before-peak-MiB")
	b.ReportMetric(peak(), "peak-MiB")
}
