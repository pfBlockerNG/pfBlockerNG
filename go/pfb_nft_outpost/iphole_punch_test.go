//go:build linux

package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A punched prefix becomes exactly itself minus the address: one prefix of each longer length, all inside it, none holding
// the address, no two overlapping. Their sizes then add up to all of the prefix but one address.
func TestAPunchedPrefixCoversExactlyTheRest(t *testing.T) {
	for _, c := range []struct{ prefix, address string }{
		{"0.0.0.0/0", "0.0.0.0"},
		{"0.0.0.0/0", "255.255.255.255"},
		{"0.0.0.0/0", "192.0.2.7"},
		{"192.0.2.0/24", "192.0.2.0"},
		{"192.0.2.0/24", "192.0.2.255"},
		{"192.0.2.0/24", "192.0.2.128"},
		{"192.0.2.6/31", "192.0.2.6"},
		{"192.0.2.6/31", "192.0.2.7"},
		{"2000::/3", "2001:db8::1"},
		{"2001:db8::/32", "2001:db8::"},
		{"2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::2/127", "2001:db8::3"},
	} {
		whole, address := netip.MustParsePrefix(c.prefix), netip.MustParseAddr(c.address)
		ms, err := members(body(punch([]string{c.prefix}, address)), map[bool]string{true: "v4", false: "v6"}[address.Is4()], false)
		if err != nil {
			t.Errorf("%s without %s is not canonical: %v", c.prefix, c.address, err)
			continue
		}
		var rest []netip.Prefix
		var lengths []int
		for _, m := range ms[0] {
			p, err := netip.ParsePrefix(m)
			if err != nil {
				p = netip.PrefixFrom(netip.MustParseAddr(m), address.BitLen())
			}
			if !whole.Contains(p.Addr()) || p.Contains(address) || slices.ContainsFunc(rest, p.Overlaps) {
				t.Errorf("%s without %s holds %s, which is outside it, holds the address or overlaps another: %q", c.prefix, c.address, m, ms[0])
			}
			rest, lengths = append(rest, p), append(lengths, p.Bits())
		}
		slices.Sort(lengths)
		var want []int
		for bits := whole.Bits() + 1; bits <= address.BitLen(); bits++ {
			want = append(want, bits)
		}
		if !slices.Equal(lengths, want) {
			t.Errorf("%s without %s has prefixes of lengths %v; want one of each of %v", c.prefix, c.address, lengths, want)
		}
	}
}

// The platform holding the set lock for the whole bound of a request makes the job busy, exit 75, with nothing changed. The
// clock is the bubble's: it moves once the job sleeps, so the time the job waited is exactly its bound.
func TestAnIPHoleJobThatCannotHaveTheSetLockInTimeIsBusy(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.7\n")
	holdLock(t, dir)
	s, nft := newTestServer(t, dir)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		exit, err := s.ipHole(link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}}, 3)
		if waited := time.Since(start); waited != requestWait {
			t.Errorf("the punch waited %v on the bubble's clock; want the request's bound, %v", waited, requestWait)
		}
		if exit != 75 || err == nil || !strings.Contains(err.Error(), "the set lock") {
			t.Errorf("the punch = %d, %v; want exit 75 naming the set lock", exit, err)
		}
	})
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.7\n" || len(nft.ran()) > 0 {
		t.Errorf("the file = %q, nft ran %q; want nothing changed", got, nft.ran())
	}
}

// A set lock that cannot be opened and a set file that cannot be read are failures, which Core does not try again as busy,
// nor takes for a table with no set file.
func TestAnIPHoleJobThatCannotReadItsFilesFails(t *testing.T) {
	for _, inTheWay := range []string{"lock", "pfB_Abuse_v4"} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, inTheWay), 0o755); err != nil { // a folder in the file's place
			t.Fatal(err)
		}
		s, nft := newTestServer(t, dir)
		if exit, err := s.ipHole(link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}}, 3); exit != 1 || err == nil {
			t.Errorf("the punch with a folder as %s = %d, %v; want exit 1 and why", inTheWay, exit, err)
		}
		if got := nft.ran(); len(got) > 0 {
			t.Errorf("the punch with a folder as %s ran nft: %q", inTheWay, got)
		}
	}
}

// The platform takes the set lock before it reads the files and loads the table: an iphole job holds it while its nft runs, so
// no load commits the old file over the refill.
func TestAnIPHoleJobHoldsTheSetLockWhileItsNftRuns(t *testing.T) {
	for _, op := range []string{"punch", "restore"} {
		dir := t.TempDir()
		putSet(t, dir, "pfB_Abuse_v4", "192.0.2.6/31\n")
		s, nft := newTestServer(t, dir)
		taken := make(chan error, 1)
		nft.before = func([]string) {
			f, err := os.Open(filepath.Join(dir, "lock"))
			if err == nil {
				err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
				_ = f.Close()
			}
			taken <- err
		}
		if o := hole(t, listening(t, s), op, "pfB_Abuse_v4", "192.0.2.7"); o != (link.Outcome{}) {
			t.Fatalf("%s = %+v; want exit 0", op, o)
		}
		if err := <-taken; err != syscall.EWOULDBLOCK {
			t.Errorf("the platform's lock attempt during the %s's nft = %v; want %v", op, err, syscall.EWOULDBLOCK)
		}
	}
}

// heldPunch serves a set of two addresses with a punch of the first under way in nft, until the test calls release.
func heldPunch(t *testing.T) (dir string, dial func() *net.UnixConn, punch *net.UnixConn, release func()) {
	t.Helper()
	dir = t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.6\n192.0.2.7\n")
	s, nft := newTestServer(t, dir)
	inNft, released := make(chan struct{}), make(chan struct{})
	first := true
	nft.before = func(args []string) {
		if args[0] == "-f" && first { // refills run one at a time, under the set lock
			first = false
			close(inNft)
			<-released
		}
	}
	release = sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	dial = listening(t, s)
	punch = startHole(t, dial(), 3, link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.6"}})
	select {
	case <-inNft:
	case <-time.After(readWait): // fails a stuck job only
		t.Fatal("STUCK: the punch did not reach nft")
	}
	return dir, dial, punch, release
}

// A hang-up never stops an iphole job, so a punch Core gave up on before its turn runs too, in its place in the order.
func TestAPunchAbandonedInTheQueueStillRuns(t *testing.T) {
	dir, dial, _, release := heldPunch(t)
	c := dial()
	queued := startHole(t, c, 3, link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}})
	probe(t, c) // it has its turn now
	_ = queued.Close()
	release()
	if o := hole(t, dial, "restore", "pfB_Abuse_v4", "198.51.100.7"); o != (link.Outcome{}) { // runs once both punches ended
		t.Fatalf("restore = %+v; want exit 0", o)
	}
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "198.51.100.7\n" {
		t.Fatalf("the file = %q; want neither punched address", got)
	}
}

// The iphole jobs have a queue of their own: the CrowdSec bouncer's requests do not wait behind one.
func TestATablesRequestDoesNotWaitForAnIPHoleJob(t *testing.T) {
	_, dial, punch, release := heldPunch(t)
	if _, err := askFor(t, dial, []string{"counts"}, nil); err != nil {
		t.Fatalf("counts while a punch runs = %v", err)
	}
	release()
	if o := holeEnd(t, punch); o != (link.Outcome{}) {
		t.Fatalf("the punch = %+v; want exit 0", o)
	}
}
