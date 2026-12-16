package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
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

// Scenario (#4740): given nothing configured, when the gateway asks, then it is handed nothing, and no certificate is missed.
func TestOwnListenersHandNothingWithoutAPlan(t *testing.T) {
	o := &ownListeners{logf: t.Logf, held: map[string]*os.File{}}
	h, err := o.Up(context.Background())
	if err != nil || len(h.Sockets)+len(h.Refused)+len(h.Cert) != 0 || h.CertErr != "" {
		t.Errorf("Up = %+v, %v; want nothing", h, err)
	}
}

// Scenario (#4740): given the Outpost's link, when Core hosts pfB-DNS with DoT on and a certificate flag, then the Outpost still
// binds every socket, and the certificate is the Outpost's to give: Core does not read the flag's file.
func TestWithTheOutpostCoreBindsNoDNSListenerItself(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	absent := filepath.Join(dir, "absent.pem")
	h := startDNSCoreOff(t, dir, nil, map[string]any{"dot": true, "dotPort": strconv.Itoa(freeDNSPort(t)), "dotInterfaces": "lo0",
		"dnsName": "dns.example"}, "--dns-tls-pem", absent)
	waitFor(t, h.ready)
	h.addr = lastListener(t, h.runningCore)
	h.outpost.mu.Lock()
	held := len(h.outpost.held["udp+tcp "+h.addr])
	h.outpost.mu.Unlock()
	if held != 2 || !h.forwarded("free.example") {
		t.Errorf("the Outpost holds %d sockets for %s, want plain DNS's two, served", held, h.addr)
	}
	if strings.Contains(h.stderr.String(), absent) {
		t.Error("Core read the certificate file itself")
	}
}
