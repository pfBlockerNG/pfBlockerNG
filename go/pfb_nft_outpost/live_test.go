//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/peercred"
)

// netnsEnv marks the test binary re-run in a network namespace of its own, where it may change nftables.
const netnsEnv = "PFB_NFT_OUTPOST_NETNS"

// declared is the platform's table with the IPv4 CrowdSec set only: the IPv6 one is declared later.
const declared = `table inet andaru {
	set crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; }
}
`

// inOwnNetns reports whether this process runs in a network namespace other than init's: only there may a test change
// nftables.
func inOwnNetns() bool {
	self, err1 := os.Readlink("/proc/self/ns/net")
	initNet, err2 := os.Readlink("/proc/1/ns/net")
	return err1 == nil && err2 == nil && self != initNet
}

// The Outpost against the kernel's nftables, in a network namespace of its own: the test binary runs itself again under
// `unshare -n`. It needs root, nft and unshare, and skips, saying which is missing, without them.
func TestLiveNftables(t *testing.T) {
	if os.Getenv(netnsEnv) == "" {
		if os.Geteuid() != 0 {
			t.Skip("the live nftables tests need root")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skipf("the live nftables tests need nft: %v", err)
		}
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skipf("the live nftables tests need unshare: %v", err)
		}
		if out, err := exec.Command(unshare, "-n", "true").CombinedOutput(); err != nil {
			t.Skipf("the live nftables tests need a network namespace of their own, and unshare -n failed: %v: %s", err, out)
		}
		cmd := exec.Command(unshare, "-n", os.Args[0], "-test.run", "^TestLiveNftables$", "-test.v", "-test.count=1",
			"-test.timeout=8m") // under the parent's 10m: a hung child panics first, so its goroutine dump reaches this log
		cmd.Env = append(os.Environ(), netnsEnv+"=1")
		out, err := cmd.CombinedOutput()
		t.Logf("in its own network namespace:\n%s", out)
		if err != nil {
			t.Fatalf("the live tests failed: %v", err)
		}
		if !bytes.Contains(out, []byte("--- PASS: TestLiveNftables")) {
			t.Fatal("the live tests did not pass in their network namespace")
		}
		return
	}
	if !inOwnNetns() {
		t.Fatalf("%s is set, but this process shares init's network namespace: it would change the host's nftables", netnsEnv)
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	nftRun(t, nftPath, declared)
	dir := t.TempDir()
	var gated atomic.Bool
	refilling, release := make(chan struct{}), make(chan struct{})
	real := runNft(nftPath)
	s := newServer(dir, "inet andaru", uint32(os.Getuid()), real, t.Logf)
	replace := s.replace
	s.replace = func(ctx context.Context, set string, body []byte) error {
		if gated.Load() {
			refilling <- struct{}{}
			<-release
		}
		return replace(ctx, set, body)
	}
	s.peerUID = peercred.UID
	waiting := make(chan struct{}, 1)
	s.waiting = func() {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	dial := listening(t, s)
	change := func(op, fam, list, file string) {
		t.Helper()
		var l []byte // flush takes no list
		if op != "flush" {
			l = []byte(list)
		}
		if err := ask(t, dial, []string{op, fam}, l); err != nil {
			t.Fatalf("%s %s = %v", op, fam, err)
		}
		if got, _ := fileOf(t, dir, tableOf[fam]); got != file {
			t.Fatalf("the file of %s = %q; want %q", tableOf[fam], got, file)
		}
	}
	kernelIs := func(set string, want ...string) {
		t.Helper()
		if got := kernel(t, nftPath, "andaru", set); !slices.Equal(got, want) {
			t.Fatalf("the kernel's %s = %q; want %q", set, got, want)
		}
	}
	countsAre := func(want map[string]link.TableCount) {
		t.Helper()
		a, err := askFor(t, dial, []string{"counts"}, nil)
		if err != nil || len(a.Counts) != len(want) || a.Counts["v4"] != want["v4"] || a.Counts["v6"] != want["v6"] {
			t.Fatalf("counts = %+v, %v; want %+v", a, err, want)
		}
	}

	liveRefill(t, nftPath)

	// Overlapping lines, a prefix and a host inside it, and adjacent prefixes load in the one transaction; the kernel holds the
	// host as part of its prefix, the file as they were sent.
	all := "10.0.0.0/25\n10.0.0.128/25\n192.0.2.0/24\n192.0.2.7\n198.51.100.7\n"
	change("replace", "v4", all, all)
	kernelIs("crowdsec_v4", "10.0.0.0/25", "10.0.0.128/25", "192.0.2.0/24", "198.51.100.7")

	// A patch merges into the file, and the set is refilled whole from it.
	change("patch", "v4", "+203.0.113.5\n-198.51.100.7\n-10.0.0.0/25\n-10.0.0.128/25\n", "192.0.2.0/24\n192.0.2.7\n203.0.113.5\n")
	kernelIs("crowdsec_v4", "192.0.2.0/24", "203.0.113.5")

	// A replace replaces the set whole.
	change("replace", "v4", "203.0.113.5\n", "203.0.113.5\n")
	kernelIs("crowdsec_v4", "203.0.113.5")

	// A set nft does not hold is a replace that ended well: the file only. Counts says so.
	change("replace", "v6", "2001:db8::7\n", "2001:db8::7\n")
	countsAre(map[string]link.TableCount{"v4": {N: 1, Exists: true}, "v6": {N: 1, Exists: false}})
	nftRun(t, nftPath, "add set inet andaru crowdsec_v6 { type ipv6_addr; flags interval; auto-merge; }\n")
	change("replace", "v6", "2001:db8::/32\n2001:db8::7\n", "2001:db8::/32\n2001:db8::7\n")
	kernelIs("crowdsec_v6", "2001:db8::/32")
	change("flush", "v6", "", "")
	kernelIs("crowdsec_v6")
	countsAre(map[string]link.TableCount{"v4": {N: 1, Exists: true}, "v6": {N: 0, Exists: true}})

	// The platform loads the table from the files, under the set lock, while replaces go on: the kernel never ends with an
	// older body than the last replace answered.
	load := func() { // under the lock the caller holds
		body, err := os.ReadFile(filepath.Join(dir, "crowdsec_v4"))
		if err != nil {
			t.Error(err)
			return
		}
		set := "set crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; }"
		if members := strings.Fields(string(body)); len(members) > 0 {
			set = "set crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; elements = { " + strings.Join(members, ", ") + " } }"
		}
		if out, err := nftInput(nftPath, "table inet andaru\ndelete table inet andaru\ntable inet andaru {\n\t"+set+"\n}\n"); err != nil {
			t.Errorf("the platform's load: %v: %s", err, out)
		}
	}
	// The platform takes the lock first: the replace waits, the load commits the file before it, then the replace refills.
	lock := holdLock(t, dir)
	replaced := make(chan error, 1)
	replaceAsync := func(list string) {
		c := dial()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // fails a stuck request only
			defer cancel()
			_, err := link.AskTables(ctx, c, []string{"replace", "v4"}, []byte(list))
			replaced <- err
		}()
	}
	replaceAsync("203.0.113.6\n")
	select {
	case <-waiting:
	case err := <-replaced:
		t.Fatalf("the replace ended (%v) before it was waiting for the lock", err)
	}
	load()
	kernelIs("crowdsec_v4", "203.0.113.5") // the load, still holding the lock, committed the last replace answered
	_ = lock.Close()
	if err := <-replaced; err != nil {
		t.Fatalf("replace = %v", err)
	}
	kernelIs("crowdsec_v4", "203.0.113.6")
	// The replace takes the lock first: the load waits until the replace ends, then reads the new file.
	gated.Store(true)
	replaceAsync("203.0.113.7\n")
	select {
	case <-refilling:
	case err := <-replaced:
		t.Fatalf("the replace ended (%v) before its refill", err)
	}
	gated.Store(false)
	lock, err = os.OpenFile(filepath.Join(dir, "lock"), os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
		t.Fatalf("the platform's lock attempt during the replace = %v; want it held", err)
	}
	locked := make(chan error, 1)
	go func() { locked <- syscall.Flock(int(lock.Fd()), syscall.LOCK_EX) }()
	close(release)
	if err := <-replaced; err != nil {
		t.Fatalf("replace = %v", err)
	}
	kernelIs("crowdsec_v4", "203.0.113.7")
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
	load()
	kernelIs("crowdsec_v4", "203.0.113.7")
	_ = lock.Close()

	// The apply job loads the pfB_ set Core publishes into the kernel, from its full body and then from a delta.
	core := newFakeCore()
	applying := newServer(dir, "inet andaru", uint32(os.Getuid()), real, t.Logf)
	applying.peerUID = peercred.UID
	applying.core = core.serve(t)
	applyDial := listening(t, applying)
	nftRun(t, nftPath, "add set inet andaru pfB_Abuse_v4 { type ipv4_addr; flags interval; auto-merge; }\n")
	first, second := "10.0.0.0/25\n10.0.0.128/25\n192.0.2.7\n", "10.0.0.0/25\n192.0.2.7\n198.51.100.0/24\n"
	for _, step := range []published{{gen: "1", body: first}, {gen: "2", body: second, baseGen: "1", baseBody: first}} {
		core.with(func(c *fakeCore) { c.res["ip-set/Abuse/ipv4"] = step })
		run := startApply(t, applyDial, `{"version":2,"trigger":"scheduled","resources":[{"id":"ip-set/Abuse/ipv4","generation":"`+
			step.gen+`","action":"deny","direction":["ingress"],"entries":3}]}`)
		if a := run.wait(t); a.outcome != (link.Outcome{}) || !strings.Contains(a.line, `"applied":{"ip-set/Abuse/ipv4":"`+step.gen+`"}`) {
			t.Fatalf("the apply of generation %s = %+v, %q; log:\n%s", step.gen, a.outcome, a.line, a.log)
		}
		if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != step.body {
			t.Fatalf("the file of pfB_Abuse_v4 = %q; want %q", got, step.body)
		}
	}
	if got := core.parts(); !slices.Equal(got, []string{"ip-set/Abuse/ipv4 members", "ip-set/Abuse/ipv4 add", "ip-set/Abuse/ipv4 remove"}) {
		t.Fatalf("the parts fetched = %v; want the full body, then the delta", got)
	}
	kernelIs("pfB_Abuse_v4", "10.0.0.0/25", "192.0.2.7", "198.51.100.0/24")

	// A temporary IP unlock: the punch takes one address out of the range in the kernel, the restore puts it back.
	before, after := []string{"198.51.100.0/30", "198.51.100.4/31", "198.51.100.6"},
		[]string{"198.51.100.8/29", "198.51.100.16/28", "198.51.100.32/27", "198.51.100.64/26", "198.51.100.128/25"}
	nftRun(t, nftPath, "add set inet andaru pfB_Abuse_v6 { type ipv6_addr; flags interval; auto-merge; }\n")
	putSet(t, dir, "pfB_Abuse_v6", "2001:db8::/126\n")
	for _, step := range []struct {
		op, set, address string
		want             []string
	}{
		{"punch", "pfB_Abuse_v4", "198.51.100.7", slices.Concat([]string{"10.0.0.0/25", "192.0.2.7"}, before, after)},
		{"punch", "pfB_Abuse_v4", "192.0.2.7", slices.Concat([]string{"10.0.0.0/25"}, before, after)},
		{"restore", "pfB_Abuse_v4", "198.51.100.7", slices.Concat([]string{"10.0.0.0/25"}, before, []string{"198.51.100.7"}, after)},
		{"restore", "pfB_Abuse_v4", "192.0.2.7", slices.Concat([]string{"10.0.0.0/25", "192.0.2.7"}, before, []string{"198.51.100.7"}, after)},
		{"punch", "pfB_Abuse_v6", "2001:db8::1", []string{"2001:db8::", "2001:db8::2/127"}},
		{"restore", "pfB_Abuse_v6", "2001:db8::1", []string{"2001:db8::", "2001:db8::1", "2001:db8::2/127"}},
	} {
		if o := hole(t, applyDial, step.op, step.set, step.address); o != (link.Outcome{}) {
			t.Fatalf("%s %s %s = %+v; want exit 0", step.op, step.set, step.address, o)
		}
		kernelIs(step.set, step.want...)
	}

	// No table at all, as under a factory or deny-all filter: a replace ends well and keeps the file; neither set exists.
	nftRun(t, nftPath, "delete table inet andaru\n")
	change("replace", "v4", "203.0.113.8\n", "203.0.113.8\n")
	countsAre(map[string]link.TableCount{"v4": {N: 1, Exists: false}, "v6": {N: 0, Exists: false}})

	liveEvents(t, nftPath)
	liveKill(t, nftPath, s, dial)
	liveKillListed(t, s, dial)
	liveCounters(t, nftPath, s, dial)
}

// nftInput runs nft -f - on script.
func nftInput(nftPath, script string) ([]byte, error) {
	cmd := exec.Command(nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	return cmd.CombinedOutput()
}

func nftRun(t *testing.T, nftPath, script string) {
	t.Helper()
	if out, err := nftInput(nftPath, script); err != nil {
		t.Fatalf("nft -f - %q: %v: %s", script, err, out)
	}
}

// kernel is the elements of set in the inet table named table, as the kernel holds them, from nft's JSON: an address, a prefix
// as address/length, a range as first-last.
func kernel(t *testing.T, nftPath, table, set string) []string {
	t.Helper()
	out, err := exec.Command(nftPath, "-j", "list", "set", "inet", table, set).Output()
	if err != nil {
		t.Fatalf("nft -j list set %s: %v", set, err)
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("nft -j list set %s: %v: %s", set, err, out)
	}
	elems := []string{}
	for _, o := range doc.Nftables {
		if o.Set == nil {
			continue
		}
		for _, raw := range o.Set.Elem {
			var e struct {
				Prefix *struct {
					Addr string `json:"addr"`
					Len  int    `json:"len"`
				} `json:"prefix"`
				Range []string `json:"range"`
			}
			var a string
			switch {
			case json.Unmarshal(raw, &a) == nil:
				elems = append(elems, a)
			case json.Unmarshal(raw, &e) == nil && e.Prefix != nil:
				elems = append(elems, fmt.Sprintf("%s/%d", e.Prefix.Addr, e.Prefix.Len))
			case len(e.Range) == 2:
				elems = append(elems, e.Range[0]+"-"+e.Range[1])
			default:
				t.Fatalf("nft listed an element of %s this test does not read: %s", set, raw)
			}
		}
	}
	return elems
}
