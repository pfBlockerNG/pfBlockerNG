package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// snapshotLoaded begins the line the decider logs while it loads a snapshot, before it serves it.
const snapshotLoaded = "DNSBL snapshot loaded from "

// snapshotState is GetDNSStatus's snapshot as the JSON of the answer has it; "" when the answer has no such field.
func (r *generationRig) snapshotState() string {
	r.t.Helper()
	res, err := r.methods["GetDNSStatus"].call(r.t.Context(), []byte(`{}`))
	if err != nil {
		r.t.Fatal(err)
	}
	b, err := json.Marshal(res)
	var answer struct {
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if err != nil || json.Unmarshal(b, &answer) != nil {
		r.t.Fatalf("GetDNSStatus = %s (%v), want an object", b, err)
	}
	return string(answer.Snapshot)
}

func (r *generationRig) wantSnapshot(when, want string) {
	r.t.Helper()
	if got := r.snapshotState(); got != want {
		r.t.Errorf("%s: snapshot = %s, want %s", when, got, want)
	}
}

// updateEnds has an Update end that left a snapshot of names; with no names it wrote no new one.
func (r *generationRig) updateEnds(names ...string) {
	r.t.Helper()
	if len(names) > 0 {
		writeSnapshot(r.t, r.file(), blockingSet(names...))
	}
	r.dns.reload()
}

// updateHandled is updateEnds, and returns once the worker's pass for it is over: the worker then waits at the stop returned.
func (r *generationRig) updateHandled(names ...string) *stop {
	r.t.Helper()
	return r.handled(func() { r.updateEnds(names...) })
}

// handled does tell, which asks the worker for a read of the platform among other work, and returns once the worker's pass for it is
// over: the worker then waits at the stop returned.
func (r *generationRig) handled(tell func()) *stop {
	r.t.Helper()
	pass := r.platform.stop()
	tell()
	<-pass.reached
	after := r.platform.stop()
	close(pass.proceed)
	r.dns.platformChanged()
	<-after.reached
	return after
}

// unreadable has reads of the snapshot file, a new one of names if there are any, fail until the function returned is called. It stays
// the same file to os.Stat, as with a read error that passes; a file mode would not stop root's reads. The worker is stopped while the
// file changes, so that it never looks at one half changed.
func (r *generationRig) unreadable(names ...string) (readable func()) {
	r.t.Helper()
	idle := r.handled(r.dns.platformChanged)
	defer close(idle.proceed)
	if len(names) > 0 {
		writeSnapshot(r.t, r.file(), blockingSet(names...))
	}
	info, err := os.Stat(r.file())
	if err != nil {
		r.t.Fatal(err)
	}
	good, err := os.ReadFile(r.file())
	if err != nil {
		r.t.Fatal(err)
	}
	write := func(b []byte) {
		r.t.Helper()
		if err := os.WriteFile(r.file(), b, 0o600); err != nil {
			r.t.Fatal(err)
		}
		if err := os.Chtimes(r.file(), info.ModTime(), info.ModTime()); err != nil {
			r.t.Fatal(err)
		}
	}
	write(make([]byte, len(good)))
	return func() {
		r.t.Helper()
		idle := r.handled(r.dns.platformChanged)
		defer close(idle.proceed)
		write(good)
	}
}

// wantLoads compares the loads of a snapshot since the rig began, and the failed ones, with those wanted.
func (r *generationRig) wantLoads(when string, loaded, failed int) {
	r.t.Helper()
	if l, f := r.loads(); l != loaded || f != failed {
		r.t.Errorf("%s: %d loads and %d failed ones, want %d and %d", when, l, f, loaded, failed)
	}
}

func (r *generationRig) file() string { return filepath.Join(r.state, "dnsbl.snapshot") }

// resolved waits until the worker has handled the last Update's end, whatever came of it.
func (r *generationRig) resolved() {
	r.t.Helper()
	waitFor(r.t, func() bool { return r.snapshotState() != `"loading"` })
}

// moved has pfB-DNS restart on another port, and returns the address.
func (r *generationRig) moved() string {
	r.t.Helper()
	port := freeport.Get(r.t)
	storeOwnPlatform(r.t, r.state, port, fakeResolver(r.t))
	r.dns.platformChanged()
	return loopbackAddr(port)
}

// serving waits until pfB-DNS serves on addr.
func (r *generationRig) serving(addr string) {
	r.t.Helper()
	waitFor(r.t, func() bool {
		return strings.Contains(r.log.String(), "listening udp+tcp "+addr) && r.status().Outcome.State == "serving"
	})
	r.addr = addr
}

// Scenario (#4850): given an Update that has ended, when its snapshot's load is still queued for the worker, then taken by it, then
// running, GetDNSStatus says loading, and served only once queries are answered from that snapshot.
func TestTheSnapshotIsReportedLoadingFromTheEndOfItsUpdateUntilItIsServed(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	r.wantSnapshot("before the Update", `"served"`)

	earlier := r.platform.stop()
	r.dns.platformChanged()
	<-earlier.reached
	r.updateEnds("later.example")
	r.wantSnapshot("queued", `"loading"`)
	if r.blocked("later.example") {
		t.Error("queued: later.example is blocked, so the load is not pending")
	}

	taken := r.platform.stop()
	close(earlier.proceed)
	<-taken.reached
	r.wantSnapshot("taken by the worker", `"loading"`)

	load := r.log.stopAt(snapshotLoaded)
	close(taken.proceed)
	<-load.reached
	r.wantSnapshot("during the load", `"loading"`)
	close(load.proceed)

	r.resolved()
	r.wantSnapshot("after the load", `"served"`)
	if !r.blocked("later.example") {
		t.Error("the snapshot is reported served, but later.example is not blocked")
	}
}

// Scenario (#4850): given a second Update that ends while the first one's snapshot loads, when that load ends, then GetDNSStatus still
// says loading until the second one's is served.
func TestAnUpdateEndingDuringALoadKeepsTheSnapshotReportedLoading(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	first := r.log.stopAt(snapshotLoaded)
	r.updateEnds("first.example")
	<-first.reached
	r.updateEnds("second.example")
	next := r.platform.stop()
	close(first.proceed)
	<-next.reached // the worker handles the second Update's end: the first one's load is over
	r.wantSnapshot("between the loads", `"loading"`)
	close(next.proceed)

	r.resolved()
	r.wantSnapshot("after both", `"served"`)
	if !r.blocked("second.example") {
		t.Error("the snapshot is reported served, but second.example is not blocked")
	}
}

// Scenario (#4850): given a pfB-DNS start that has read the snapshot file, when an Update ends with a new one, then GetDNSStatus says
// loading though the worker could hand it to no decider, also once pfB-DNS serves the older one, until the new one is served.
func TestAnUpdateEndingWhilePfbDNSStartsIsReportedLoadingUntilItsSnapshotIsServed(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	boot := r.log.stopAt(snapshotLoaded)
	addr := r.moved()
	<-boot.reached

	after := r.updateHandled("later.example")
	r.wantSnapshot("during the start", `"loading"`)
	close(after.proceed)

	load := r.log.stopAt(snapshotLoaded)
	close(boot.proceed)
	<-load.reached
	r.serving(addr)
	if r.blocked("later.example") {
		t.Error("the start read the new snapshot: it tests nothing")
	}
	r.wantSnapshot("started with the older snapshot", `"loading"`)
	close(load.proceed)

	r.resolved()
	r.wantSnapshot("after the load", `"served"`)
	if !r.blocked("later.example") {
		t.Error("the snapshot is reported served, but later.example is not blocked")
	}
}

// Scenario (#4850): given an Update that ended while pfB-DNS starts, when the worker then handles a change of the unlocks with no
// Update, then GetDNSStatus still says loading: that pass served no snapshot.
func TestAnUnlockChangeWhilePfbDNSStartsKeepsTheSnapshotReportedLoading(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	boot := r.log.stopAt(snapshotLoaded)
	defer close(boot.proceed)
	r.moved()
	<-boot.reached
	ended := r.updateHandled("later.example")
	unlocked := r.handled(func() {
		r.dns.tell(func(w *wants) { w.config, w.unlocks = true, true })
		close(ended.proceed)
	})
	defer close(unlocked.proceed)
	r.wantSnapshot("after the unlocks", `"loading"`)
}

// Scenario (#4850): given an Update whose snapshot does not load, then GetDNSStatus says failed, after a restart of pfB-DNS and an
// Update that wrote no new one too, until a snapshot loads.
func TestASnapshotThatDoesNotLoadIsReportedFailed(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	replaceFile(t, r.file(), "not a snapshot", 0o600)
	r.updateEnds()
	r.resolved()
	r.wantSnapshot("a damaged snapshot", `"failed"`)
	if !r.blocked("blocked.example") {
		t.Error("the earlier snapshot is not served any more")
	}

	r.updateEnds()
	r.resolved()
	r.wantSnapshot("the next Update, which wrote none", `"failed"`)

	r.serving(r.moved())
	r.wantSnapshot("a start from the damaged snapshot", `"failed"`)

	r.updateEnds("later.example")
	r.resolved()
	r.wantSnapshot("the next snapshot", `"served"`)
}

// Scenario (#4944): given a snapshot that did not load after its Update, when a later Update ends that wrote none, then the file is
// tried again, once: it stays failed while it cannot be read, and is served once it can. Nothing but an Update's end tries it.
func TestASnapshotThatDidNotLoadIsTriedAgainAtTheNextUpdatesEnd(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	readable := r.unreadable("later.example")
	r.updateEnds()
	r.resolved()
	r.wantSnapshot("its Update", `"failed"`)
	r.wantLoads("its Update", 1, 1)

	r.updateEnds()
	r.resolved()
	r.wantSnapshot("an Update while it cannot be read", `"failed"`)
	r.wantLoads("an Update while it cannot be read", 1, 2)
	if !r.blocked("blocked.example") {
		t.Error("the earlier snapshot is not served any more")
	}

	readable()
	close(r.handled(func() { r.dns.tell(func(w *wants) { w.config, w.settings, w.unlocks = true, true, true }) }).proceed)
	r.wantSnapshot("readable, with no Update", `"failed"`)
	r.wantLoads("readable, with no Update", 1, 2)

	r.updateEnds()
	r.resolved()
	r.wantSnapshot("an Update once it can be read", `"served"`)
	if !r.blocked("later.example") {
		t.Error("later.example is not blocked: the snapshot is not served")
	}

	r.updateEnds()
	r.resolved()
	r.wantLoads("an Update after it was served", 2, 2)
}

// Scenario (#4944): given a pfB-DNS start whose read of the snapshot failed, when pfB-DNS serves, then the file is not tried again until
// an Update ends, which serves it though it wrote none.
func TestASnapshotThatDidNotLoadAtAStartIsTriedAgainAtTheNextUpdatesEnd(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	readable := r.unreadable()
	r.serving(r.moved())
	readable()
	close(r.handled(r.dns.platformChanged).proceed) // after what the start told the worker to do
	r.wantSnapshot("the start", `"failed"`)
	r.wantLoads("the start", 1, 1)
	if r.blocked("blocked.example") {
		t.Error("blocked.example is blocked after the start: the snapshot did load")
	}

	r.updateEnds()
	r.resolved()
	r.wantSnapshot("the next Update", `"served"`)
	r.wantLoads("the next Update", 2, 1)
	if !r.blocked("blocked.example") {
		t.Error("blocked.example is not blocked: the snapshot is not served")
	}
}

// Scenario (#4944): given a pfB-DNS start whose read of the snapshot failed, when an Update that wrote none ends before pfB-DNS serves,
// then GetDNSStatus says loading until then, and the file is tried again once it does.
func TestAnUpdateEndingDuringAStartThatDidNotLoadTheSnapshotHasItTriedAgain(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	readable := r.unreadable()
	boot := r.log.stopAt("DNSBL snapshot not loaded")
	addr := r.moved()
	<-boot.reached
	readable()
	ended := r.updateHandled()
	r.wantSnapshot("during the start", `"loading"`)
	close(ended.proceed)
	close(boot.proceed)

	r.serving(addr)
	r.resolved()
	r.wantSnapshot("after the start", `"served"`)
	r.wantLoads("after the start", 2, 1)
	if !r.blocked("blocked.example") {
		t.Error("blocked.example is not blocked: the snapshot is not served")
	}
}

// Scenario (#4850): given an Update that wrote no new snapshot, then GetDNSStatus says served once the worker handled its end, and
// nothing is loaded.
func TestAnUpdateWithoutANewSnapshotIsReportedServed(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	loads := strings.Count(r.log.String(), snapshotLoaded)
	taken := r.platform.stop()
	r.updateEnds()
	<-taken.reached
	r.wantSnapshot("before the worker looked", `"loading"`)
	close(taken.proceed)

	r.resolved()
	r.wantSnapshot("after it", `"served"`)
	if got := strings.Count(r.log.String(), snapshotLoaded); got != loads {
		t.Errorf("%d loads, want the %d before the Update", got, loads)
	}
}

// Scenario (#4850): GetDNSStatus's snapshot is null while pfB-DNS serves nothing, or serves without the DNSBL; an Update that ends then
// stays loading only while pfB-DNS is to serve, also when it is turned off with that load outstanding.
func TestTheSnapshotIsNullWithoutPfbDNSOrItsDNSBL(t *testing.T) {
	off := map[string]map[string]json.RawMessage{"dns": {"pfbDnsEnabled": json.RawMessage(`false`)}}
	noDNSBL := map[string]map[string]json.RawMessage{"policy/dnsbl": {"enabled": json.RawMessage(`false`)}}
	for _, c := range []struct {
		name, state string
		changes     map[string]map[string]json.RawMessage
	}{{"pfB-DNS off", "stopped", off}, {"DNSBL off", "serving", noDNSBL}} {
		t.Run(c.name, func(t *testing.T) {
			r := newGenerationRig(t, settings.Production())
			generation, read := r.noticed(c.changes)
			close(read.proceed)
			waitFor(t, func() bool { return r.status().Generation >= generation })
			if got := r.status().Outcome.State; got != c.state {
				t.Fatalf("outcome %s, want %s", got, c.state)
			}
			r.wantSnapshot("before the Update", `null`)
			r.updateEnds("later.example")
			r.resolved()
			r.wantSnapshot("after it", `null`)
		})
	}
	t.Run("turned off after a failed start", func(t *testing.T) {
		r := newGenerationRig(t, settings.Production())
		taken, err := net.ListenPacket("udp", ":0") // every address, IPv4 and IPv6
		if err != nil {
			t.Fatal(err)
		}
		defer taken.Close()
		storeOwnPlatform(t, r.state, taken.LocalAddr().(*net.UDPAddr).Port, fakeResolver(t))
		r.dns.platformChanged()
		waitFor(t, func() bool { return r.status().Outcome.State == "failed" })
		after := r.updateHandled("later.example")
		r.wantSnapshot("a start that failed and is tried again", `"loading"`)
		close(after.proceed)

		_, read := r.noticed(off)
		close(read.proceed)
		r.resolved()
		r.wantSnapshot("turned off", `null`)
	})
}
