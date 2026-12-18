//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// startHole sends an iphole job on c with n descriptors, as Core's stand-in does with its stdin, stdout and stderr, and
// returns its control channel.
func startHole(t *testing.T, c *net.UnixConn, n int, j link.Job) *net.UnixConn {
	t.Helper()
	j.Name = "iphole"
	var files []*os.File
	for range n {
		files = append(files, tempFile(t, "fd", ""))
	}
	ctrl, err := link.Start(c, j, files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	return ctrl
}

// holeEnd is the outcome of the job ctrl controls.
func holeEnd(t *testing.T, ctrl *net.UnixConn) link.Outcome {
	t.Helper()
	_ = ctrl.SetReadDeadline(time.Now().Add(readWait)) // fails a stuck job only
	var o link.Outcome
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
		t.Fatalf("the iphole job's outcome: %v", err)
	}
	return o
}

// hole runs one iphole job to its end.
func hole(t *testing.T, dial func() *net.UnixConn, args ...string) link.Outcome {
	t.Helper()
	return holeEnd(t, startHole(t, dial(), 3, link.Job{Args: args}))
}

func putSet(t *testing.T, dir, set, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, set), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A punch takes the address out of every member of the set that holds it, leaving the prefixes that cover the rest of that
// member; a restore adds the address alone. Each refills the set whole, then writes the file, and done twice is done.
func TestAPunchTakesTheAddressOutAndARestorePutsItBack(t *testing.T) {
	for _, c := range []struct{ name, set, address, body, punched, restored string }{
		{"a host member", "pfB_Abuse_v4", "192.0.2.7", "192.0.2.6\n192.0.2.7\n", "192.0.2.6\n", "192.0.2.6\n192.0.2.7\n"},
		{"the only member", "pfB_Abuse_v4", "192.0.2.7", "192.0.2.7\n", "", "192.0.2.7\n"},
		{"a containing prefix", "pfB_Abuse_v4", "192.0.2.5", "10.0.0.0/8\n192.0.2.0/29\n",
			"10.0.0.0/8\n192.0.2.0/30\n192.0.2.4\n192.0.2.6/31\n", "10.0.0.0/8\n192.0.2.0/30\n192.0.2.4\n192.0.2.5\n192.0.2.6/31\n"},
		{"nested containing members", "pfB_Abuse_v4", "192.0.2.1", "192.0.2.0/29\n192.0.2.0/31\n192.0.2.1\n",
			"192.0.2.0\n192.0.2.2/31\n192.0.2.4/30\n", "192.0.2.0\n192.0.2.1\n192.0.2.2/31\n192.0.2.4/30\n"},
		{"an address no member holds", "pfB_Abuse_v4", "198.51.100.7", "192.0.2.0/24\n", "192.0.2.0/24\n", "192.0.2.0/24\n198.51.100.7\n"},
		{"an IPv6 prefix, the address not in its one spelling", "pfB_Abuse_v6", "2001:DB8:0::2", "2001:db8::/125\n2001:db8::2\n",
			"2001:db8::/127\n2001:db8::3\n2001:db8::4/126\n", "2001:db8::/127\n2001:db8::2\n2001:db8::3\n2001:db8::4/126\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			putSet(t, dir, c.set, c.body)
			s, nft := newTestServer(t, dir)
			dial := listening(t, s)
			var want []string
			for _, step := range []struct{ op, body string }{{"punch", c.punched}, {"punch", c.punched}, {"restore", c.restored}, {"restore", c.restored}} {
				if o := hole(t, dial, step.op, c.set, c.address); o != (link.Outcome{}) {
					t.Fatalf("%s = %+v; want exit 0", step.op, o)
				}
				if got, _ := fileOf(t, dir, c.set); got != step.body {
					t.Fatalf("the file after the %s = %q; want %q", step.op, got, step.body)
				}
				want = append(want, string(script("inet andaru", c.set, []byte(step.body))))
				if got := nft.ran(); !slices.Equal(got, want) { // also when the file already held the body
					t.Fatalf("nft ran %q; want %q", got, want)
				}
			}
		})
	}
}

// A job outside punch or restore, a pfBlockerNG table and an address of its family, with its three descriptors and no
// environment, is refused with exit 2, which Core reads as refused before any change.
func TestAnIPHoleJobOutsideItsFormIsRefusedAndChangesNothing(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.0/24\n")
	putSet(t, dir, "pfB_Abuse_v6", "2001:db8::/32\n")
	putSet(t, dir, "crowdsec_v4", "192.0.2.1\n")
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	good := []string{"punch", "pfB_Abuse_v4", "192.0.2.1"}
	for _, c := range []struct {
		files int
		job   link.Job
	}{
		{3, link.Job{}},
		{3, link.Job{Args: good[:2]}},
		{3, link.Job{Args: append(slices.Clone(good), "extra")}},
		{3, link.Job{Args: []string{"flush", "pfB_Abuse_v4", "192.0.2.1"}}},
		{3, link.Job{Args: []string{"punch", "crowdsec_v4", "192.0.2.1"}}},
		{3, link.Job{Args: []string{"punch", "pfB_../Abuse_v4", "192.0.2.1"}}},
		{3, link.Job{Args: []string{"punch", "pfB_Abuse_v4", "2001:db8::1"}}},
		{3, link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.0/25"}}},
		{3, link.Job{Args: []string{"punch", "pfB_Abuse_v6", "fe80::1%em0"}}},
		{3, link.Job{Args: []string{"punch", "pfB_Abuse_v6", "::ffff:192.0.2.1"}}},
		{3, link.Job{Args: good, Env: []string{"PFB_X=1"}}},
		{2, link.Job{Args: good}},
		{4, link.Job{Args: good}},
	} {
		o := holeEnd(t, startHole(t, dial(), c.files, c.job))
		if o.Exit != 2 || !strings.HasPrefix(o.Err, "refused: the iphole job takes ") {
			t.Errorf("%+v with %d descriptors = %+v; want exit 2 and why", c.job, c.files, o)
		}
	}
	for set, body := range map[string]string{"pfB_Abuse_v4": "192.0.2.0/24\n", "pfB_Abuse_v6": "2001:db8::/32\n", "crowdsec_v4": "192.0.2.1\n"} {
		if got, _ := fileOf(t, dir, set); got != body {
			t.Errorf("the file of %s = %q; want it unchanged", set, got)
		}
	}
	if got := nft.ran(); len(got) > 0 {
		t.Errorf("refused jobs ran nft: %q", got)
	}
}

// A table with no set file stays without one: refilled from one address, the set would lose the rest of it.
func TestAnIPHoleJobOnATableWithNoSetFileChangesNothing(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	for _, op := range []string{"punch", "restore"} {
		if o := hole(t, dial, op, "pfB_Abuse_v4", "192.0.2.1"); o != (link.Outcome{}) {
			t.Errorf("%s = %+v; want exit 0", op, o)
		}
	}
	if got, ok := fileOf(t, dir, "pfB_Abuse_v4"); ok {
		t.Errorf("a set file was made: %q", got)
	}
	if got := nft.ran(); len(got) > 0 {
		t.Errorf("nft ran %q; want nothing", got)
	}
}

// A set nft does not hold is a job done: the platform fills the set from the file when it declares it. Any other nft error
// is the job's failure: the file stays, and the reason Core reads, an outcome's last line, is nft's error.
func TestAnIPHoleJobWhoseNftFails(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.6\n192.0.2.7\n")
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	fails := func(out string) {
		nft.mu.Lock()
		defer nft.mu.Unlock()
		nft.out, nft.err = out, errors.New("exit status 1")
	}
	fails("/dev/stdin:1:1-30: Error: Could not process rule: Cannot allocate memory\nflush set inet andaru pfB_Abuse_v4\n^^^^^^^^^^^^^^\n")
	o := hole(t, dial, "punch", "pfB_Abuse_v4", "192.0.2.7")
	if o.Exit != 1 || !strings.Contains(o.Err, "Cannot allocate memory") || strings.Contains(o.Err, "\n") {
		t.Errorf("a punch nft refuses = %+v; want exit 1 and nft's error on one line", o)
	}
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.6\n192.0.2.7\n" {
		t.Errorf("the file after it = %q; want it unchanged", got)
	}
	fails("/dev/stdin:1:23-34: Error: No such file or directory\nflush set inet andaru pfB_Abuse_v4\n")
	if o := hole(t, dial, "punch", "pfB_Abuse_v4", "192.0.2.7"); o != (link.Outcome{}) {
		t.Errorf("a punch of a set nft does not hold = %+v; want exit 0", o)
	}
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.6\n" {
		t.Errorf("the file after it = %q; want the punched body", got)
	}
}

// A punch whose file cannot be written fails after its refill; the restore Core then sends refills the set from the file,
// which still holds the address.
func TestAPunchWhoseFileIsNotWrittenIsPutBackByTheRestore(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.6/31\n")
	inTheWay := filepath.Join(dir, ".pfB_Abuse_v4.tmp", "x") // a folder where the temporary file goes
	if err := os.MkdirAll(inTheWay, 0o755); err != nil {
		t.Fatal(err)
	}
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if o := hole(t, dial, "punch", "pfB_Abuse_v4", "192.0.2.7"); o.Exit != 1 || o.Err == "" {
		t.Fatalf("a punch whose file cannot be written = %+v; want exit 1 and why", o)
	}
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.6/31\n" {
		t.Fatalf("the file after it = %q; want it unchanged", got)
	}
	if err := os.RemoveAll(filepath.Dir(inTheWay)); err != nil {
		t.Fatal(err)
	}
	if o := hole(t, dial, "restore", "pfB_Abuse_v4", "192.0.2.7"); o != (link.Outcome{}) {
		t.Fatalf("restore = %+v; want exit 0", o)
	}
	want := string(script("inet andaru", "pfB_Abuse_v4", []byte("192.0.2.6/31\n192.0.2.7\n")))
	if got := nft.ran(); len(got) != 2 || got[1] != want {
		t.Fatalf("nft ran %q; want the restore to refill %q", got, want)
	}
}

// A file that does not read fails the job before anything changes.
func TestAnIPHoleJobOnAFileThatDoesNotReadChangesNothing(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.7\nnot an address\n")
	s, nft := newTestServer(t, dir)
	if o := hole(t, listening(t, s), "punch", "pfB_Abuse_v4", "192.0.2.7"); o.Exit != 1 || !strings.Contains(o.Err, "pfB_Abuse_v4") {
		t.Errorf("punch = %+v; want exit 1 naming the set", o)
	}
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.7\nnot an address\n" || len(nft.ran()) > 0 {
		t.Errorf("the file = %q, nft ran %q; want nothing changed", got, nft.ran())
	}
}

// GIVEN a punch under way in nft, which Core hangs up, and the restore that undoes it sent after it
// WHEN the punch's nft ends
// THEN the punch still runs to its end and the restore runs after it, so the address is back in the set.
func TestIPHoleJobsRunInOrderAndToTheirEndWhenCoreHangsUp(t *testing.T) {
	dir := t.TempDir()
	putSet(t, dir, "pfB_Abuse_v4", "192.0.2.6/31\n")
	s, nft := newTestServer(t, dir)
	inNft, release := make(chan struct{}, 2), make(chan struct{})
	nft.before = func([]string) { inNft <- struct{}{}; <-release }
	dial := listening(t, s)
	punch := startHole(t, dial(), 3, link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}})
	ended := make(chan error, 1)
	go func() {
		_, err := punch.Read(make([]byte, 1)) // an outcome, or the test's own close of it
		ended <- err
	}()
	await(t, inNft, ended, "it ran nft")
	_ = punch.Close() // Core gave up on it
	c := dial()
	restore := startHole(t, c, 3, link.Job{Args: []string{"restore", "pfB_Abuse_v4", "192.0.2.7"}})
	probe(t, c) // the restore has its turn now
	close(release)
	if o := holeEnd(t, restore); o != (link.Outcome{}) {
		t.Fatalf("the restore = %+v; want it to wait for the punch and end with exit 0", o)
	}
	want := []string{string(script("inet andaru", "pfB_Abuse_v4", []byte("192.0.2.6\n"))),
		string(script("inet andaru", "pfB_Abuse_v4", []byte("192.0.2.6\n192.0.2.7\n")))}
	if got := nft.ran(); !slices.Equal(got, want) {
		t.Fatalf("nft ran %q; want the punch, then the restore: %q", got, want)
	}
	if got, _ := fileOf(t, dir, "pfB_Abuse_v4"); got != "192.0.2.6\n192.0.2.7\n" {
		t.Fatalf("the file = %q; want the address back", got)
	}
}

// GIVEN an apply fetching its sets from Core
// WHEN an iphole job comes
// THEN it ends with exit 75 and changes nothing, since the apply's refill would undo it; once the apply ended, it runs.
func TestAnIPHoleJobIsBusyWhileAnApplyRuns(t *testing.T) {
	hold, held := make(chan struct{}), make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) {
		r.core.res["ip-set/Abuse/ipv4"] = published{gen: "2", body: "192.0.2.6/31\n"}
		r.core.hold, r.core.held = hold, held
	})
	putSet(t, r.dir, "pfB_Abuse_v4", "192.0.2.7\n")
	run := r.start(t, request("scheduled", []string{set("ip-set/Abuse/ipv4", "2")}, ""))
	run.reach(t, held)
	if o := hole(t, r.dial, "punch", "pfB_Abuse_v4", "192.0.2.7"); o.Exit != 75 || o.Err == "" {
		t.Errorf("a punch while an apply runs = %+v; want exit 75 and why", o)
	}
	if got, _ := fileOf(t, r.dir, "pfB_Abuse_v4"); got != "192.0.2.7\n" || len(r.nft.ran()) > 0 {
		t.Errorf("the busy punch left the file %q and ran nft %q; want nothing changed", got, r.nft.ran())
	}
	r.core.with(func(c *fakeCore) { c.hold = nil })
	close(hold)
	wantExit(t, run.wait(t), 0)
	if o := hole(t, r.dial, "punch", "pfB_Abuse_v4", "192.0.2.7"); o != (link.Outcome{}) {
		t.Fatalf("the punch after the apply = %+v; want exit 0", o)
	}
	if got, _ := fileOf(t, r.dir, "pfB_Abuse_v4"); got != "192.0.2.6\n" {
		t.Fatalf("the file = %q; want the apply's body without the address", got)
	}
}

// An apply that starts while an iphole job runs waits for it before it asks Core for anything.
func TestAnApplyWaitsForARunningIPHoleJob(t *testing.T) {
	inNft, release, waiting := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	r := newApplyRig(t, func(r *applyRig) {
		r.core.res["ip-set/Abuse/ipv4"] = published{gen: "2", body: "198.51.100.7\n"}
		r.nft.before = func([]string) {
			select {
			case inNft <- struct{}{}:
			case <-release:
			}
			<-release
		}
		r.s.waiting = func() { waiting <- struct{}{} }
	})
	putSet(t, r.dir, "pfB_Abuse_v4", "192.0.2.6/31\n")
	punch := startHole(t, r.dial(), 3, link.Job{Args: []string{"punch", "pfB_Abuse_v4", "192.0.2.7"}})
	ended := make(chan link.Outcome, 1)
	go func() {
		var o link.Outcome
		_ = json.NewDecoder(punch).Decode(&o)
		ended <- o
	}()
	select {
	case <-inNft:
	case o := <-ended:
		t.Fatalf("the punch ended (%+v) before it ran nft", o)
	}
	run := r.start(t, request("scheduled", []string{set("ip-set/Abuse/ipv4", "2")}, ""))
	run.reach(t, waiting)
	if got := r.core.count(); got != 0 {
		t.Errorf("the apply called Core %d times while the punch ran; want none", got)
	}
	close(release)
	if o := <-ended; o != (link.Outcome{}) {
		t.Errorf("the punch = %+v; want exit 0", o)
	}
	wantExit(t, run.wait(t), 0)
	if got, _ := fileOf(t, r.dir, "pfB_Abuse_v4"); got != "198.51.100.7\n" {
		t.Errorf("the file = %q; want the apply's body", got)
	}
}

// A punch and its restore leave the set's cursor: the file is no longer that cursor's body, so the next apply sends none,
// fetches the full body, and the set is Core's again, entry for entry.
func TestAnApplyAfterARestoreReplacesTheSetFromTheFullBody(t *testing.T) {
	const id, full = "ip-set/Abuse/ipv4", "192.0.2.0/30\n"
	r := newApplyRig(t, func(r *applyRig) { r.core.res[id] = published{gen: "1", body: full} })
	r.write(t, id, "pfB_Abuse_v4", "1", full)
	for _, op := range []string{"punch", "restore"} {
		if o := hole(t, r.dial, op, "pfB_Abuse_v4", "192.0.2.1"); o != (link.Outcome{}) {
			t.Fatalf("%s = %+v; want exit 0", op, o)
		}
		if got := r.cursor(t, id); got != cursorJSON("1", full) {
			t.Fatalf("the cursor after the %s = %s; want it as it was", op, got)
		}
	}
	if got, _ := fileOf(t, r.dir, "pfB_Abuse_v4"); got != "192.0.2.0\n192.0.2.1\n192.0.2.2/31\n" {
		t.Fatalf("the file after the restore = %q; want the address beside the rest", got)
	}
	wantExit(t, r.apply(t, request("scheduled", []string{set(id, "1")}, "")), 0)
	if sent, parts := r.core.sent(id), r.core.parts(); !slices.Equal(sent, []string{"{}"}) || !slices.Equal(parts, []string{id + " members"}) {
		t.Errorf("the apply sent the cursors %q and fetched %q; want no cursor and the full body", sent, parts)
	}
	if got, _ := fileOf(t, r.dir, "pfB_Abuse_v4"); got != full {
		t.Errorf("the file after the apply = %q; want %q", got, full)
	}
	if got := r.nft.ran(); len(got) != 3 || got[2] != string(script("inet andaru", "pfB_Abuse_v4", []byte(full))) {
		t.Errorf("nft ran %q; want the punch, the restore and the apply's refill with the full body", got)
	}
}
