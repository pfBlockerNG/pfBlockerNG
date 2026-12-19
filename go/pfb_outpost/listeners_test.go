package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// freePort is a port nothing listens on, TCP or UDP, on 127.0.0.1.
func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err == nil {
			_ = c.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// fakePlatform is the settings job as the Outpost runs it: its listeners op answers with what the test sets, and each unbound
// op is recorded with whether port, the plain DNS port, was bound at that moment.
type fakePlatform struct {
	mu      sync.Mutex
	mode    string // pfbdns mode
	spoa    string
	port    int    // the Resolver's port: plain DNS
	dot     int    // DoT's port; 0: off
	fail    bool   // the listeners op fails
	noStart int    // how many unbound starts fail next
	back    bool   // the Resolver is disabled: pfB-DNS has no plan unless Standalone
	noMove  string // why the Resolver cannot be moved: "" moves it
	keep    bool   // pfB-DNS stays enabled: a start leaves Unbound off its port and says so (held)
	ifs     string // pfB-DNS's plain DNS interface list; "": lo0
	reads   int
	unbound []string      // "move:bound" / "stop:bound" / "start:free"
	notices []string      // the texts of the Outpost's core_notice requests
	gate    chan struct{} // the listeners op waits for it, once it said it entered
	entered chan struct{}
}

func (p *fakePlatform) settings(t *testing.T) func([]byte) ([]byte, error) {
	return func(req []byte) ([]byte, error) {
		var r struct{ Op, Action string }
		if err := json.Unmarshal(req, &r); err != nil {
			t.Errorf("request %s: %v", req, err)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		switch r.Op {
		case "unbound":
			state := "free"
			if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port}); err != nil {
				state = "bound"
			} else {
				_ = c.Close()
			}
			p.unbound = append(p.unbound, r.Action+":"+state)
			if r.Action == "move" && p.noMove != "" {
				return []byte(`{"version":1,"error":{"code":"unavailable","message":"` + p.noMove + `"}}`), nil
			}
			if r.Action == "start" && p.noStart > 0 {
				p.noStart--
				return []byte(`{"version":1,"error":{"code":"internal","message":"Unbound did not start"}}`), nil
			}
			if r.Action == "start" && p.keep {
				return []byte(`{"version":1,"held":true}`), nil
			}
			return []byte(`{"version":1}`), nil
		case "core_notice":
			var n struct{ Text string }
			_ = json.Unmarshal(req, &n)
			p.notices = append(p.notices, n.Text)
			return []byte(`{"version":1}`), nil
		case "listeners":
			p.reads++
			if p.gate != nil {
				p.entered <- struct{}{}
				gate := p.gate
				p.mu.Unlock()
				<-gate
				p.mu.Lock()
			}
			if p.fail {
				return []byte(`{"version":1,"error":{"code":"unavailable","message":"config.xml is locked"}}`), nil
			}
			pfbdns := map[string]any{"interfaces": cmp.Or(p.ifs, "lo0"), "mode": p.mode, "servers": "system", "dnsName": "dns.example",
				"dot": p.dot != 0, "dotPort": fmt.Sprint(p.dot), "dotInterfaces": "lo0"}
			doc := map[string]any{"pfbdns": pfbdns, "pfbDns": true, "enabled": true, "spoa": p.spoa,
				"dns": json.RawMessage(fmt.Sprintf(`{"interfaces":{"lo0":{"state":"up","addresses":["127.0.0.1"]}},
					"resolver":{"enabled":%t,"port":"%d"},"system":{"servers":[{"address":"192.0.2.53"}]}}`, !p.back, p.port))}
			out, err := json.Marshal(map[string]any{"version": 1, "listeners": doc})
			return out, err
		}
		t.Errorf("unexpected settings request %s", req)
		return nil, fmt.Errorf("unexpected")
	}
}

func newTestListeners(t *testing.T, p *fakePlatform) *listeners {
	t.Helper()
	dir := t.TempDir()
	l := newListeners(dir, dir, "", t.Logf)
	l.settings, l.retryWait = p.settings(t), 0
	t.Cleanup(l.stop)
	return l
}

// held is the answer's sockets as "<kind> <addr>", with the descriptors closed.
func held(t *testing.T, b link.Bound, files []*os.File) []string {
	t.Helper()
	if len(files) != len(b.Sockets) {
		t.Fatalf("%d descriptors for %d sockets", len(files), len(b.Sockets))
	}
	var out []string
	for i, s := range b.Sockets {
		out = append(out, s.Kind+" "+s.Addr)
		_ = files[i].Close()
	}
	return out
}

// askHeld asks l as Core does and returns the answer's sockets (held).
func askHeld(t *testing.T, l *listeners, name string) []string {
	t.Helper()
	b, files, _ := l.ask(name)
	return held(t, b, files)
}

// Scenario: pfB-DNS's listeners exist only while Core's gateway serves. Given the settings ask for plain DNS and DoT, when Core
// asks for the set before its gateway is up, then it gets none; when it says it serves, then the Outpost binds them; when it says
// it no longer serves, then they are closed.
func TestTheOutpostBindsDNSListenersOnlyWhileCoreServes(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t), dot: freePort(t)}
	l := newTestListeners(t, p)
	plain, dot := fmt.Sprintf("127.0.0.1:%d", p.port), fmt.Sprintf("127.0.0.1:%d", p.dot)

	if got := askHeld(t, l, link.Listeners); slices.ContainsFunc(got, func(s string) bool { return strings.HasSuffix(s, plain) }) {
		t.Fatalf("before Core serves: %v, want no DNS listener", got)
	}
	got := askHeld(t, l, link.ListenersUp)
	for _, w := range []string{"tcp " + plain, "udp " + plain, "dot " + dot} {
		if !slices.Contains(got, w) {
			t.Errorf("Core serves: %v, want %s among them", got, w)
		}
	}
	if got := askHeld(t, l, link.ListenersDown); len(got) != 0 {
		t.Errorf("Core no longer serves: %v, want none", got)
	}
	if c, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port}); err != nil {
		t.Errorf("after ListenersDown the plain DNS port is still bound: %v", err)
	} else {
		_ = c.Close()
	}
}

// A reconcile with nothing changed keeps every socket: a client that connected before it is accepted on the socket handed after it.
func TestAnUnchangedReconcileKeepsTheSameSockets(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	askHeld(t, l, link.ListenersUp)
	client, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", p.port))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	b, files, _ := l.ask(link.Listeners)
	defer closeAll(files)
	i := slices.Index(b.Sockets, link.Socket{Kind: "tcp", Addr: fmt.Sprintf("127.0.0.1:%d", p.port)})
	if i < 0 {
		t.Fatalf("the second answer %+v has no plain TCP socket", b.Sockets)
	}
	ln, err := net.FileListener(files[i])
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("the connection made before the reconcile is not on the socket handed after it: %v", err)
	}
	_ = c.Close()
}

// Scenario: Standalone takes port 53 over from Unbound and never leaves it unanswered. When Core says it serves, the Outpost binds
// plain DNS before it stops Unbound; when Core no longer serves (or exits), it closes plain DNS before it starts Unbound again.
func TestStandaloneBindsBeforeItStopsUnboundAndGivesItBackAfterItCloses(t *testing.T) {
	for _, end := range []string{"down", "core exit", "outpost stop"} {
		t.Run(end, func(t *testing.T) {
			p := &fakePlatform{mode: "standalone", port: freePort(t)}
			l := newTestListeners(t, p)
			if got := askHeld(t, l, link.Listeners); len(got) != 0 || len(p.unbound) != 0 {
				t.Fatalf("before Core serves: sockets %v, Unbound %v; want none and Unbound untouched", got, p.unbound)
			}
			askHeld(t, l, link.ListenersUp)
			if !slices.Equal(p.unbound, []string{"stop:bound"}) {
				t.Fatalf("Unbound calls %v, want one stop once plain DNS was bound", p.unbound)
			}
			switch end {
			case "down":
				askHeld(t, l, link.ListenersDown)
			case "core exit":
				l.coreGone()
			case "outpost stop":
				l.stop()
			}
			if !slices.Equal(p.unbound, []string{"stop:bound", "start:free"}) {
				t.Errorf("Unbound calls %v, want it started again once plain DNS was closed", p.unbound)
			}
		})
	}
}

// Scenario (#4303): Unbound mode takes port 53 over at runtime, never leaves it unanswered, and config.xml never records it. When
// Core says it serves, the Outpost binds plain DNS before it moves the Resolver off its port; when Core no longer serves (or exits,
// or the Outpost stops), it closes plain DNS before it gives Unbound back as config.xml has it.
func TestUnboundModeBindsBeforeItMovesTheResolverAndGivesItBackAfterItCloses(t *testing.T) {
	for _, end := range []string{"down", "core exit", "outpost stop"} {
		t.Run(end, func(t *testing.T) {
			p := &fakePlatform{mode: "unbound", port: freePort(t)}
			l := newTestListeners(t, p)
			if got := askHeld(t, l, link.Listeners); len(got) != 0 || len(p.unboundCalls()) != 0 {
				t.Fatalf("before Core serves: sockets %v, Unbound %v; want none and Unbound untouched", got, p.unboundCalls())
			}
			if got := askHeld(t, l, link.ListenersUp); !slices.Contains(got, fmt.Sprintf("udp 127.0.0.1:%d", p.port)) {
				t.Fatalf("Core serves: sockets %v, want plain DNS bound", got)
			}
			if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound"}) {
				t.Fatalf("Unbound calls %v, want one move once plain DNS was bound", got)
			}
			switch end {
			case "down":
				askHeld(t, l, link.ListenersDown)
			case "core exit":
				l.coreGone()
			case "outpost stop":
				l.stop()
			}
			if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free"}) {
				t.Errorf("Unbound calls %v, want it given back once plain DNS was closed", got)
			}
		})
	}
}

// Scenario (#4303): a Resolver that cannot be moved (an admin's port: line in its Custom Options) keeps its port. The Outpost binds
// no DNS listener, refuses each with the reason, and gives Unbound back as config.xml has it; the SPOA listener is not affected.
func TestAResolverThatCannotBeMovedKeepsItsPort(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t), noMove: "the Custom Options hold a port: line"}
	p.spoa = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l := newTestListeners(t, p)
	b, files, _ := l.ask(link.ListenersUp)
	got := held(t, b, files)
	if !slices.Equal(got, []string{"spoa " + p.spoa}) {
		t.Errorf("sockets %v, want the SPOA listener alone", got)
	}
	key := fmt.Sprintf("udp+tcp 127.0.0.1:%d", p.port)
	if !strings.Contains(b.Refused[key], "the Custom Options hold a port: line") {
		t.Errorf("refused %v, want %s refused with the reason the Resolver was not moved", b.Refused, key)
	}
	if calls := p.unboundCalls(); !slices.Equal(calls, []string{"move:bound", "start:free"}) {
		t.Errorf("Unbound calls %v, want the refused move followed by plain DNS closed and Unbound given back", calls)
	}
	if !portFree(t, p.port) {
		t.Errorf("plain DNS port %d is held although the Resolver keeps it", p.port)
	}
}

// Scenario (#4672): Core asks again while the Resolver cannot be moved. Plain DNS bound beside an Unbound that keeps the port takes
// queries nobody answers, so after a refusal the port is bound only once a move succeeds.
func TestARetryAfterARefusedMoveTakesNoQueryFromUnbound(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t), noMove: "the Custom Options hold a port: line"}
	l := newTestListeners(t, p)
	for range 2 {
		b, files, _ := l.ask(link.ListenersUp)
		held(t, b, files)
	}
	if calls := p.unboundCalls(); !slices.Equal(calls, []string{"move:bound", "start:free", "move:free", "start:free"}) {
		t.Errorf("Unbound calls %v, want the second move asked with the port left to Unbound", calls)
	}
	p.noMove = ""
	b, files, _ := l.ask(link.ListenersUp)
	if key := fmt.Sprintf("udp 127.0.0.1:%d", p.port); !slices.Contains(held(t, b, files), key) {
		t.Errorf("once the Resolver can be moved, want %s bound: %+v", key, b)
	}
	l.ask(link.ListenersUp)
	if calls := p.unboundCalls(); calls[len(calls)-1] != "move:bound" {
		t.Errorf("Unbound calls %v, want the next move asked with the port bound", calls)
	}
}

// A burst of requests costs at most two reconciles: the one running, and one shared by every request that came meanwhile.
func TestABurstOfReconcilesCollapsesIntoTwoRuns(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t), gate: make(chan struct{}), entered: make(chan struct{}, 2)}
	l := newTestListeners(t, p)
	first := l.join()
	<-p.entered // the first run is reading its inputs
	var later []<-chan struct{}
	for range 10 {
		later = append(later, l.join())
	}
	close(p.gate)
	<-first
	for _, done := range later {
		<-done
	}
	if p.reads != 2 {
		t.Errorf("a burst of 11 reconciles read the settings %d times, want 2", p.reads)
	}
}

// A listener that cannot be bound is refused under the key pfB-DNS's status uses, with the system's reason; the rest are bound.
func TestAListenerThatCannotBeBoundIsRefusedWithItsReason(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t), dot: freePort(t)}
	taken, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port})
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	l := newTestListeners(t, p)
	b, files, _ := l.ask(link.ListenersUp)
	got := held(t, b, files)
	key := fmt.Sprintf("udp+tcp 127.0.0.1:%d", p.port)
	if !strings.Contains(b.Refused[key], "address already in use") {
		t.Errorf("refused %v, want %s refused as in use", b.Refused, key)
	}
	if !slices.Contains(got, fmt.Sprintf("dot 127.0.0.1:%d", p.dot)) {
		t.Errorf("sockets %v, want DoT bound beside the refusal", got)
	}
}

// Scenario: the SPOA listener follows its setting with no Core restart. Given SPOA on a TCP address, when the address moves to
// another, then the old socket is closed and the new one is bound; when SPOA is turned off, it goes too.
func TestTheSPOAListenerFollowsItsSetting(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	tcp := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	p.spoa = tcp
	l := newTestListeners(t, p)
	if got := askHeld(t, l, link.Listeners); !slices.Equal(got, []string{"spoa " + tcp}) {
		t.Fatalf("SPOA on %s: %v, want its socket alone", tcp, got)
	}
	moved := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	p.mu.Lock()
	p.spoa = moved
	p.mu.Unlock()
	if got := askHeld(t, l, link.Listeners); !slices.Equal(got, []string{"spoa " + moved}) {
		t.Fatalf("SPOA moved to %s: %v, want its socket alone", moved, got)
	}
	if c, err := net.Dial("tcp4", tcp); err == nil {
		_ = c.Close()
		t.Errorf("the old SPOA address %s still accepts", tcp)
	}
	p.mu.Lock()
	p.spoa = ""
	p.mu.Unlock()
	if got := askHeld(t, l, link.Listeners); len(got) != 0 {
		t.Errorf("SPOA off: %v, want no socket", got)
	}
}

// Scenario (#4804): the SPOA port saved again with leading zeros is the address already held. Given Core serves on its copy of the
// socket, then the Outpost keeps the socket and hands it over again under the same address, and refuses nothing.
func TestTheSPOAPortWithLeadingZerosIsTheSameAddress(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	p := &fakePlatform{mode: "unbound", port: freePort(t), spoa: addr}
	l := newTestListeners(t, p)
	b, files, _ := l.ask(link.Listeners)
	defer func() { // Core's copy, open while the Outpost is asked again
		for _, f := range files {
			_ = f.Close()
		}
	}()
	if len(b.Sockets) != 1 || b.Sockets[0].Addr != addr {
		t.Fatalf("SPOA on %s: sockets %v, refused %v; want its socket", addr, b.Sockets, b.Refused)
	}
	p.mu.Lock()
	p.spoa = fmt.Sprintf("127.0.0.1:0%d", port)
	p.mu.Unlock()
	again, copies, _ := l.ask(link.Listeners)
	if got := held(t, again, copies); !slices.Equal(got, []string{"spoa " + addr}) || len(again.Refused) != 0 {
		t.Errorf("SPOA on %s: sockets %v, refused %v; want %s kept", p.spoa, got, again.Refused, addr)
	}
}

// Scenario (#4776, #4413): HAProxy reaches Core's SPOA listener on loopback TCP alone. Given a unix: SPOA address, then the Outpost
// binds nothing, removes nothing at its path, and says why.
func TestTheOutpostRefusesAUnixSPOAAddress(t *testing.T) {
	dir, err := os.MkdirTemp("", "outpost") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	foreign := filepath.Join(dir, "other-service.sock")
	ln, err := net.Listen("unix", foreign)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	before, err := os.Lstat(foreign)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{foreign, filepath.Join(dir, "spoa.sock")} {
		p := &fakePlatform{mode: "unbound", port: freePort(t), spoa: "unix:" + path}
		l := newTestListeners(t, p)
		b, files, _ := l.ask(link.Listeners)
		if got := held(t, b, files); len(got) != 0 {
			t.Errorf("SPOA on unix:%s: %v, want no socket", path, got)
		}
		if b.Refused["spoa unix:"+path] == "" {
			t.Errorf("refused %v, want unix:%s refused", b.Refused, path)
		}
	}
	if after, err := os.Lstat(foreign); err != nil || !os.SameFile(before, after) {
		t.Errorf("the foreign socket %s was replaced (%v)", foreign, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "spoa.sock")); err == nil {
		t.Error("a socket was bound at the unix: SPOA path")
	}
}

// Settings that cannot be read change nothing: the sockets held stay, and the answer says why.
func TestUnreadableSettingsKeepTheListenersHeld(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	before := askHeld(t, l, link.ListenersUp)
	p.mu.Lock()
	p.fail = true
	p.mu.Unlock()
	b, files, _ := l.ask(link.Listeners)
	if got := held(t, b, files); !slices.Equal(got, before) || !strings.Contains(b.Err, "config.xml is locked") {
		t.Errorf("unreadable settings: %v, err %q; want %v kept and the reason", got, b.Err, before)
	}
}

// A listener request carries no data: one that does is refused, and binds nothing.
func TestAListenerRequestWithDataIsRefused(t *testing.T) {
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	go serveJobs(mine, t.TempDir(), "", localFeeds{}, newTestListeners(t, p), nil, t.Logf)
	c, err := net.FileConn(theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctrl, err := link.Start(c.(*net.UnixConn), link.Job{Name: link.ListenersUp, Args: []string{"0.0.0.0:53"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	b, files, err := link.ReadBound(ctrl)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.Err, "refused") || len(files) != 0 || p.reads != 0 {
		t.Errorf("a request with data: %+v, %d files, %d settings reads; want it refused before any read", b, len(files), p.reads)
	}
}
