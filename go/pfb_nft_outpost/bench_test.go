//go:build linux

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// peakMiB is the peak memory of this process so far.
func peakMiB() float64 {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return float64(u.Maxrss) / 1024
}

// BenchmarkRefillOfAMillion measures a refill of a set of 1,000,000 addresses, its file included: from empty, then over a full
// set with another million. It reports each one's time and the peak memory of the whole process, the making of the lists
// included. bench_refill.sh runs it as root in a network namespace of its own; it is no gate.
func BenchmarkRefillOfAMillion(b *testing.B) {
	nftPath := benchNft(b)
	benchRefills(b, nftPath, "", []benchStep{{"empty-to-1M", inCoreOrder(hosts("10.0.0.0", 1_000_000))}, {"1M-to-1M", inCoreOrder(hosts("10.0.0.1", 1_000_000))}})
}

// BenchmarkRefillBesideAMillion measures a refill of a set of 100 addresses beside a set of 1,000,000.
func BenchmarkRefillBesideAMillion(b *testing.B) {
	nftPath := benchNft(b)
	benchRefills(b, nftPath, hosts("10.0.0.0", 1_000_000), []benchStep{{"100-beside-1M", inCoreOrder(hosts("192.0.2.0", 100))}})
}

type benchStep struct{ name, body string }

// benchNft is the path of nft, for a benchmark that may run here; it skips the others before they make their lists.
func benchNft(b *testing.B) string {
	b.Helper()
	if os.Geteuid() != 0 || !inOwnNetns() {
		b.Skip("bench_refill.sh runs this as root in a network namespace of its own")
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		b.Fatal(err) // bench_refill.sh asks for a measurement: a run without nft must not pass as one
	}
	return nftPath
}

// inCoreOrder is body with its lines in byte order, as Core sends them, which is not the order of the addresses.
func inCoreOrder(body string) string {
	lines := strings.Fields(body)
	slices.Sort(lines)
	return strings.Join(lines, "\n") + "\n"
}

func benchRefills(b *testing.B, nftPath, beside string, steps []benchStep) {
	// a table no platform has: an operator's own namespace may hold a live inet andaru
	declare := `table inet pfb_bench
delete table inet pfb_bench
table inet pfb_bench {
	set pfB_B_v4 { type ipv4_addr; flags interval; auto-merge; }
	set pfB_Beside_v4 { type ipv4_addr; flags interval; auto-merge; }
}
`
	if beside != "" {
		declare += "add element inet pfb_bench pfB_Beside_v4 { " + strings.Join(strings.Fields(beside), ", ") + " }\n"
	}
	b.ResetTimer()
	for range b.N {
		b.StopTimer() // each iteration starts from an empty set
		if out, err := nftInput(nftPath, declare); err != nil {
			b.Fatalf("%v: %s", err, out)
		}
		s := newServer(b.TempDir(), "inet pfb_bench", 0, nil, b.Logf)
		before := peakMiB()
		b.StartTimer()
		for _, step := range steps {
			start := time.Now()
			if err := s.load(b.Context(), "pfB_B_v4", []byte(step.body), false); err != nil {
				b.Fatalf("%s: %v", step.name, err)
			}
			b.ReportMetric(time.Since(start).Seconds(), step.name+"-s")
		}
		b.ReportMetric(before, "before-peak-MiB")
		b.ReportMetric(peakMiB(), "peak-MiB")
	}
}

// BenchmarkKillListedOfAMillion measures a kill-listed of a set of 1,000,000 addresses against 200,000 connections in the kernel's
// table, 2,000 of which it ends: its time and the process's peak memory. bench_refill.sh runs it, in a process of its own.
func BenchmarkKillListedOfAMillion(b *testing.B) {
	nftPath := benchNft(b)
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
	before := peakMiB()
	b.ResetTimer()
	if n, err := s.killListed(b.Context(), []byte("set ip-set/B/ipv4\n")); err != nil || n != ended {
		b.Fatalf("kill-listed = %d, %v; want %d ended", n, err, ended)
	}
	b.StopTimer()
	b.ReportMetric(b.Elapsed().Seconds(), "s")
	b.ReportMetric(before, "before-peak-MiB")
	b.ReportMetric(peakMiB(), "peak-MiB")
}
