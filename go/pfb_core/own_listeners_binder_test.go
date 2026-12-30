package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// Scenario (#4740): given sockets handed once, when the gateway asks again, then it is handed the very same sockets: a client that
// connected before the second Up is accepted on what that Up handed. When it stops serving, then nothing of them stays bound.
func TestOwnListenersHandTheSameSocketsUntilDownClosesThem(t *testing.T) {
	ctx := context.Background()
	o := &ownListeners{logf: t.Logf, held: map[string]*os.File{}}
	o.plan.Store(&dnslisten.Plan{Listen: []string{"127.0.0.1"}}) // port 0: the kernel picks
	up := func() *net.TCPListener {
		t.Helper()
		h, err := o.Up(ctx)
		if err != nil || len(h.Sockets) != 2 || len(h.Refused) != 0 {
			t.Fatalf("Up = %+v, %v; want plain DNS's two sockets and no refusal", h, err)
		}
		var tcp *net.TCPListener
		for _, s := range h.Sockets {
			if s.Kind == "tcp" {
				ln, err := net.FileListener(s.File)
				if err != nil {
					t.Fatal(err)
				}
				tcp = ln.(*net.TCPListener)
			}
			_ = s.File.Close()
		}
		return tcp
	}

	first := up()
	client, err := net.Dial("tcp", first.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = first.Close()
	second := up()
	addr := second.Addr().(*net.TCPAddr)
	_ = second.SetDeadline(time.Now().Add(watchdog))
	conn, err := second.Accept()
	if err != nil {
		t.Fatalf("the second Up handed another socket: the client waiting on the first is not on it: %v", err)
	}
	_ = conn.Close()
	_ = second.Close()

	if tcp, err := dnslisten.ListenTCP("127.0.0.1", addr.Port); err == nil {
		_ = tcp.Close()
		t.Fatal("before Down the address is free: the sockets are not kept")
	}
	o.Down(ctx)
	tcp, udp, err := dnslisten.ListenPlain("127.0.0.1", addr.Port)
	if err != nil {
		t.Fatalf("after Down the address is still held: %v", err)
	}
	_, _ = tcp.Close(), udp.Close()
}

// Scenario (#4740): given plain DNS's address held by another program and DoT after it in the plan, when the gateway asks, then plain DNS
// is refused under one key for its two sockets, with the system's reason, and DoT is handed over. When the plan then names no listener,
// then the next Up closes the DoT socket.
func TestOwnListenersGoOnAfterARefusalAndCloseWhatThePlanDrops(t *testing.T) {
	other, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	addr := other.Addr().(*net.TCPAddr)
	o := &ownListeners{logf: t.Logf, held: map[string]*os.File{}}
	o.plan.Store(&dnslisten.Plan{Listen: []string{"127.0.0.1"}, Port: addr.Port, DoTListen: []string{"127.0.0.1"}})
	h, err := o.Up(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if why := h.Refused["udp+tcp "+addr.String()]; len(h.Refused) != 1 || !strings.Contains(why, "address already in use") {
		t.Errorf("refused %v, want only udp+tcp %s, in use", h.Refused, addr)
	}
	if len(h.Sockets) != 1 || h.Sockets[0].Kind != "dot" {
		t.Fatalf("handed %+v, want the DoT socket alone", h.Sockets)
	}
	ln, err := net.FileListener(h.Sockets[0].File)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_, _ = ln.Close(), h.Sockets[0].File.Close()

	o.plan.Store(&dnslisten.Plan{})
	if h, err = o.Up(context.Background()); err != nil || len(h.Sockets)+len(h.Refused) != 0 {
		t.Fatalf("Up = %+v, %v; want nothing for a plan that names no listener", h, err)
	}
	freed, err := dnslisten.ListenTCP("127.0.0.1", port)
	if err != nil {
		t.Fatalf("the DoT address the plan dropped is still held: %v", err)
	}
	_ = freed.Close()
}

// Scenario (#4740): given a held socket that cannot be copied, when the gateway asks, then it gets an error, not a lost listener, so that
// it serves on and asks again; and the copy made before it is closed.
func TestASocketThatCannotBeCopiedIsAnErrorNotARefusal(t *testing.T) {
	ctx := context.Background()
	addr := loopbackAddr(freeport.Get(t))
	_, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	o := &ownListeners{logf: t.Logf, held: map[string]*os.File{}}
	o.plan.Store(&dnslisten.Plan{Listen: []string{"127.0.0.1"}, Port: port})
	h, err := o.Up(ctx)
	if err != nil || len(h.Sockets) != 2 {
		t.Fatalf("Up = %+v, %v; want plain DNS's two sockets", h, err)
	}
	for _, s := range h.Sockets {
		_ = s.File.Close()
	}

	_ = o.held["udp "+addr].Close() // TCP comes first, and is copied
	if h, err = o.Up(ctx); err == nil || len(h.Sockets)+len(h.Refused) != 0 {
		t.Fatalf("Up = %+v, %v; want only an error", h, err)
	}
	o.Down(ctx)
	freed, err := dnslisten.ListenTCP("127.0.0.1", port)
	if err != nil {
		t.Fatalf("the copy made before the failure is still open: %v", err)
	}
	_ = freed.Close()
}

// Scenario (#4740): given no link and a settings program, when Core hosts pfB-DNS, then its platform document is dns_platform.json, and
// it serves on the port that names.
func TestWithoutTheOutpostThePlatformDocumentIsTheFileWhateverTheSettingsBackend(t *testing.T) {
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
	upstream := fakeResolver(t)
	port := freeport.Get(t)
	storeOwnPlatform(t, state, port, upstream)
	adapter := dnsAdapter(t, dnsReadReply(t, 1, nil, nil))
	h := &dnsHost{dir: dir, adapter: adapter, addr: loopbackAddr(port),
		runningCore: startCore(t, dir, append(dnsPaths(t, dir), "--settings-backend-cmd", adapter.path)...)}
	waitFor(t, h.ready)
	if !h.forwarded("free.example") {
		t.Errorf("pfB-DNS does not serve on %s, the file's port", h.addr)
	}
}

// Scenario (#6527): given --dns-platform-file, when Core hosts pfB-DNS, then that file is its platform document and the one in the state
// directory is not read; when the platform replaces the file and says so, then pfB-DNS serves by the new one.
func TestThePlatformDocumentIsTheFileTheFlagNames(t *testing.T) {
	dir := scratchDir(t)
	state, run := filepath.Join(dir, "state"), filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
	storeOwnSettings(t, state, 1, nil)
	upstream := fakeResolver(t)
	ports := distinctPorts(t, 3)
	storeOwnPlatform(t, state, ports[0], upstream)
	document := filepath.Join(run, "generation.json")
	place := func(port int) { // as the platform does: written beside it, then renamed over it
		t.Helper()
		storeOwnPlatform(t, run, port, upstream)
		if err := os.Rename(filepath.Join(run, "dns_platform.json"), document); err != nil {
			t.Fatal(err)
		}
	}
	place(ports[1])
	h := &dnsHost{dir: dir, addr: loopbackAddr(ports[1]),
		runningCore: startCore(t, dir, append(dnsPaths(t, dir), "--dns-platform-file", document)...)}
	waitFor(t, h.ready)
	if got := lastListener(t, h.runningCore); got != h.addr || !h.forwarded("free.example") {
		t.Fatalf("pfB-DNS serves on %s, want %s, the port the flag's file names", got, h.addr)
	}

	place(ports[2])
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	h.addr = loopbackAddr(ports[2])
	waitFor(t, func() bool { return lastListener(t, h.runningCore) == h.addr })
	if !h.forwarded("free.example") {
		t.Errorf("pfB-DNS does not serve on %s, the port the replaced file names", h.addr)
	}
}

// Scenario (#4740): given nothing configured, when the gateway asks, then it is handed nothing, and no certificate is missed.
func TestOwnListenersHandNothingWithoutAPlan(t *testing.T) {
	o := &ownListeners{logf: t.Logf, held: map[string]*os.File{}}
	h, err := o.Up(context.Background())
	if err != nil || len(h.Sockets)+len(h.Refused)+len(h.Cert) != 0 || h.CertErr != "" {
		t.Errorf("Up = %+v, %v; want nothing", h, err)
	}
}

// Scenario (#4740): given the Outpost's link, when Core hosts pfB-DNS with DoT on and a certificate flag, then the Outpost still
// binds every socket, and the certificate is the Outpost's to give: Core does not open the flag's file, a FIFO no one writes, on which
// it would wait and never be ready.
func TestWithTheOutpostCoreBindsNoDNSListenerItself(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	fifo := filepath.Join(dir, "tls.pem")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	h := startDNSCoreOff(t, dir, nil, map[string]any{"dot": true, "dotPort": strconv.Itoa(freeport.Get(t)), "dotInterfaces": "lo0",
		"dnsName": "dns.example"}, "--dns-tls-pem", fifo)
	t.Cleanup(func() { // before Core's stop: a Core that waits on the FIFO is let go
		if t.Failed() {
			if f, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
				_ = f.Close()
			}
		}
	})
	waitFor(t, h.ready)
	h.addr = lastListener(t, h.runningCore)
	h.outpost.mu.Lock()
	held := len(h.outpost.held["udp+tcp "+h.addr])
	h.outpost.mu.Unlock()
	if held != 2 || !h.forwarded("free.example") {
		t.Errorf("the Outpost holds %d sockets for %s, want plain DNS's two, served", held, h.addr)
	}
}
