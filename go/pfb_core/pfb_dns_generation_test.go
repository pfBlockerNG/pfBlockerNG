package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// stop is a point a goroutine of pfB-DNS waits at: it closes reached there, and goes on once the test closes proceed.
type stop struct{ reached, proceed chan struct{} }

func newStop() *stop { return &stop{make(chan struct{}), make(chan struct{})} }

func (s *stop) wait() {
	close(s.reached)
	<-s.proceed
}

// steppedPlatform is the file platform whose next read of the document can be stopped at its begin (stop).
type steppedPlatform struct {
	fileDNS
	next atomic.Pointer[stop]
}

func (p *steppedPlatform) Platform(ctx context.Context) (json.RawMessage, error) {
	if s := p.next.Swap(nil); s != nil {
		s.wait()
	}
	return p.fileDNS.Platform(ctx)
}

func (p *steppedPlatform) stop() *stop {
	s := newStop()
	p.next.Store(s)
	return s
}

// steppedLog keeps pfB-DNS's log, and can stop the goroutine that logs a line (stopAt).
type steppedLog struct {
	syncBuffer
	at atomic.Pointer[lineStop]
}

type lineStop struct {
	*stop
	line string
}

// stopAt has the next line that begins with line wait at the stop returned; no other line can be logged meanwhile.
func (l *steppedLog) stopAt(line string) *stop {
	s := &lineStop{newStop(), line}
	l.at.Store(s)
	return s.stop
}

func (l *steppedLog) Write(b []byte) (int, error) {
	if s := l.at.Load(); s != nil && strings.HasPrefix(string(b), s.line) && l.at.CompareAndSwap(s, nil) {
		s.wait()
	}
	return l.syncBuffer.Write(b)
}

// generationRig is pfB-DNS serving on sockets it binds itself, with its worker's reads of the platform in the test's hand.
type generationRig struct {
	*dnsHost
	dns      *pfbDNS
	platform *steppedPlatform
	log      *steppedLog
	state    string // Core's state directory
	store    *settings.Store
	methods  map[string]method
}

func newGenerationRig(t *testing.T, schema settings.Schema) *generationRig {
	t.Helper()
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
	storeOwnSettings(t, state, 1, nil)
	port := freeport.Get(t)
	storeOwnPlatform(t, state, port, fakeResolver(t))
	store, err := settings.Open(state, schema)
	if err != nil {
		t.Fatal(err)
	}
	pfbLog := &steppedLog{}
	r := &generationRig{log: pfbLog, state: state, store: store, methods: settingsMethods(store),
		dnsHost: &dnsHost{runningCore: &runningCore{t: t, stderr: &pfbLog.syncBuffer}, addr: loopbackAddr(port)}}
	r.methods["SetTemporaryUnlocks"] = method{}
	logger := log.New(pfbLog, "", 0)
	r.platform = &steppedPlatform{fileDNS: fileDNS{document: filepath.Join(state, "dns_platform.json"), logger: logger}}
	r.dns = newPfbDNS(t.Context(), dns.Paths{StatsDir: dir, LogDir: dir}, state, r.platform,
		&ownListeners{logf: logger.Printf, held: map[string]*os.File{}}, store, nil, nil, nil, nil, logger)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("pfB-DNS's log:\n%s", pfbLog.String())
		}
		r.dns.stop()
	})
	r.dns.wrap(r.methods)
	waitFor(t, func() bool { return r.status().Outcome.State == "serving" })
	booted := r.platform.stop() // reached once the worker has taken what the boot told it to do, the settings among it
	r.dns.platformChanged()
	<-booted.reached
	close(booted.proceed)
	return r
}

func (r *generationRig) status() dns.Status {
	r.t.Helper()
	st, err := r.dns.gateway.Status()
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

// noticed saves changes of the settings and sends their SettingsChanged while the worker is stopped in an earlier change, so
// that it takes both as one; it returns the generation the notice named, and the stop the worker's read for it then meets.
func (r *generationRig) noticed(changes map[string]map[string]json.RawMessage) (uint64, *stop) {
	r.t.Helper()
	earlier := r.platform.stop()
	r.dns.platformChanged()
	<-earlier.reached
	defer close(earlier.proceed) // on a failure too, as the cleanup waits for the worker
	if _, err := r.store.Save(r.t.Context(), changes); err != nil {
		r.t.Fatal(err)
	}
	res, err := r.methods["SettingsChanged"].call(r.t.Context(), []byte(`{}`))
	if err != nil {
		r.t.Fatal(err)
	}
	b, err := json.Marshal(res)
	var answer struct {
		DNSGeneration uint64 `json:"dnsGeneration"`
	}
	if err != nil || json.Unmarshal(b, &answer) != nil || answer.DNSGeneration == 0 {
		r.t.Fatalf("SettingsChanged = %s (%v), want a dnsGeneration", b, err)
	}
	return answer.DNSGeneration, r.platform.stop()
}

// holdDecider keeps the serving decider inside a load of its snapshot until the returned function is called: it takes no settings
// meanwhile, and answers queries as before.
func (r *generationRig) holdDecider() (release func()) {
	r.t.Helper()
	load := r.log.stopAt("DNSBL snapshot loaded from ") // logged during the load
	loaded := make(chan struct{})
	go func() { defer close(loaded); r.dns.gateway.Reload(nil) }()
	<-load.reached
	return sync.OnceFunc(func() { close(load.proceed); <-loaded })
}

var noAAAAForV6 = map[string]map[string]json.RawMessage{
	"dns": {"noAaaa": json.RawMessage(`true`), "noAaaaList": json.RawMessage(`[{"domain": "v6.example"}]`)}}

// Scenario (#4842): given a settings notice whose listeners are the ones served, when GetDNSStatus reports its generation applied,
// then pfB-DNS serves the DNSBL settings of that notice. The decider is busy from the moment the worker reads the platform for the
// notice, so settings handed to it only after that cannot be served when the generation is reported.
func TestTheGenerationIsReportedOnlyOnceTheDNSBLSettingsOfItsNoticeAreServed(t *testing.T) {
	r := newGenerationRig(t, settings.Production())
	if got := r.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 1 || got[0] != upstreamAAAA {
		t.Fatalf("before the notice the AAAA of v6.example = %v, want the forwarded [%v]", got, upstreamAAAA)
	}
	generation, read := r.noticed(noAAAAForV6)
	<-read.reached
	release := r.holdDecider()
	defer release()
	close(read.proceed)

	waitFor(t, func() bool { return r.status().Generation >= generation })
	if got := r.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 0 {
		t.Errorf("generation %d is reported applied while the AAAA of v6.example = %v, want none: its noAAAA list is not served yet",
			generation, got)
	}
}

// Scenario (#4842): given settings the decider refuses, when their notice also moves the listener, then pfB-DNS serves on the new one,
// but GetDNSStatus does not report the generation applied, until a later notice brings settings the decider takes. The schema here
// lets through a TLD with a line break, which the production schema refuses.
func TestTheGenerationOfSettingsTheDeciderRefusesIsNotReported(t *testing.T) {
	schema := settings.Production()
	for _, p := range schema.Projections {
		for _, f := range p.Fields {
			if p.ID == "policy/dnsbl" && f.Name == "tldAllowGtld" {
				f.Items[0].Pattern = ""
			}
		}
	}
	r := newGenerationRig(t, schema)
	refused, read := r.noticed(map[string]map[string]json.RawMessage{"policy/dnsbl": {"tldAllow": json.RawMessage(`true`), "tldAllowGtld": json.RawMessage(`[{"tld": "a\nb"}]`)}})
	<-read.reached
	port := freeport.Get(t)
	storeOwnPlatform(t, r.state, port, fakeResolver(t))
	close(read.proceed)

	// the listener is logged while the outcome is starting: serving again, the step for the notice has ended
	waitFor(t, func() bool {
		return strings.Contains(r.log.String(), "listening udp+tcp "+loopbackAddr(port)) && r.status().Outcome.State == "serving"
	})
	waitFor(t, func() bool { return strings.Contains(r.log.String(), "the settings are not served") })
	if got := r.status().Generation; got >= refused {
		t.Errorf("generation %d is reported applied, though the decider refused the settings of generation %d", got, refused)
	}

	taken, read := r.noticed(map[string]map[string]json.RawMessage{"policy/dnsbl": {"tldAllow": json.RawMessage(`false`), "tldAllowGtld": json.RawMessage(`[]`)}})
	close(read.proceed)
	waitFor(t, func() bool { return r.status().Generation >= taken })
}

// Scenario (#4842): given a settings notice that came while the platform document could not be read, when the document can be read and
// pfB-DNS serves, then the notice's generation is reported, though the notice itself is long handled. PlatformChanged asks for the
// document as its retry does: for nothing else.
func TestTheGenerationOfANoticeBeforeTheFirstPlatformDocumentIsReportedOncePfbDNSServes(t *testing.T) {
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
	storeOwnSettings(t, state, 1, nil)
	h := &dnsHost{dir: dir, runningCore: startCore(t, dir, dnsPaths(t, dir)...)}
	generation := h.told()
	reads := func() int { return strings.Count(h.stderr.String(), noPlatformLog) }
	document := filepath.Join(state, "dns_platform.json")
	// the first failed read may belong to work taken before the notice; the second comes after the notice was taken. Each fails for a
	// reason of its own, because Core logs a reason once
	for _, change := range []func() error{
		func() error { return os.WriteFile(document, []byte("no JSON"), 0o600) },
		func() error { return os.Remove(document) },
	} {
		before := reads()
		if err := change(); err != nil {
			t.Fatal(err)
		}
		wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
		waitFor(t, func() bool { return reads() > before })
	}
	if st := h.dnsStatus(); st.Generation != 0 || st.Outcome.State != "stopped" {
		t.Fatalf("without a platform document: generation %d, outcome %+v; want nothing applied and nothing served", st.Generation, st.Outcome)
	}

	storeOwnPlatform(t, state, freeport.Get(t), fakeResolver(t))
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	waitFor(t, h.ready)
	if got := h.dnsStatus().Generation; got < generation {
		t.Errorf("pfB-DNS serves, but reports generation %d applied, want generation %d of the earlier notice", got, generation)
	}
}
