// Core without the Outpost's link binds pfB-DNS's listeners itself (#4740): its settings are settings.json and its platform
// document dns_platform.json, both in the state directory.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// overrideA is the host override router.example.
var overrideA = netip.MustParseAddr("192.0.2.53")

// storeOwnSettings writes settings.json at revision: pfBlockerNG, pfB-DNS and DNSBL on, pfB-DNS on loopback in Unbound mode, with
// pfbdns over the pfbdns settings. A test writes the file, as the platform would: pfbdns is read-only through the API.
func storeOwnSettings(t *testing.T, state string, revision int, pfbdns map[string]any) {
	t.Helper()
	over := map[string]map[string]any{"dns": {"pfbDnsEnabled": true}, "maintenance": {"enabled": true},
		"policy/dnsbl": {"enabled": true}, "pfbdns": {"interfaces": "lo0"}}
	for name, v := range pfbdns {
		over["pfbdns"][name] = v
	}
	projections := map[string]any{}
	for _, p := range settings.Production().Projections {
		projections[p.ID] = map[string]any{"values": projectionDefaults(t, p.ID, over[p.ID])}
	}
	b, err := json.Marshal(map[string]any{"format": 1, "revision": revision, "projections": projections})
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, filepath.Join(state, "settings.json"), string(b), 0o600)
}

// storeOwnPlatform writes dns_platform.json: plain DNS on port, Unbound's backend at upstream, and one host override.
func storeOwnPlatform(t *testing.T, state string, port int, upstream string) {
	t.Helper()
	_, backend, _ := net.SplitHostPort(upstream)
	doc := platform.Document{Version: platform.Version}
	doc.DNS.SetFacts(dnslisten.Facts{
		Interfaces:    map[string]dnslisten.Interface{"lo0": {State: "up", Addresses: []string{"127.0.0.1"}}},
		Resolver:      dnslisten.Resolver{Enabled: true, Port: strconv.Itoa(port), BackendPort: backend, Loopback: "127.0.0.1"},
		HostOverrides: []dnslisten.HostOverride{{Host: "router", Domain: "example", Addresses: []string{overrideA.String()}}},
	}, nil)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, filepath.Join(state, "dns_platform.json"), string(b), 0o600)
}

// distinctPorts are n loopback ports, each free for UDP and TCP now and none twice.
func distinctPorts(t *testing.T, n int) []int {
	t.Helper()
	var ports []int
	for len(ports) < n {
		if p := freeDNSPort(t); !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

// startOwnCore starts a Core with no job link that hosts pfB-DNS, and waits until it serves. It returns Unbound's fake backend too.
func startOwnCore(t *testing.T, pfbdns map[string]any, extra ...string) (*dnsHost, string) {
	t.Helper()
	upstream := fakeResolver(t)
	return startOwnCoreOn(t, upstream, freeDNSPort(t), pfbdns, extra...), upstream
}

// startOwnCoreOn is startOwnCore with plain DNS on port and Unbound's fake backend at upstream, which the caller starts before it picks
// a port: the kernel could give the backend a port that is only picked.
func startOwnCoreOn(t *testing.T, upstream string, port int, pfbdns map[string]any, extra ...string) *dnsHost {
	t.Helper()
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
	storeOwnSettings(t, state, 1, pfbdns)
	storeOwnPlatform(t, state, port, upstream)
	h := &dnsHost{dir: dir, runningCore: startCore(t, dir, append(dnsPaths(t, dir), extra...)...)}
	if strings.Contains(h.stderr.String(), "pfB-DNS does not serve") {
		t.Fatalf("Core without the Outpost serves no DNS")
	}
	waitFor(t, func() bool { return h.ready() })
	h.addr = lastListener(t, h.runningCore)
	return h
}

// askTCP is ask over TCP: the addresses of the A answer for name.
func (h *dnsHost) askTCP(name string) []netip.Addr {
	h.t.Helper()
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", h.addr)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	got, err := r.LookupNetIP(ctx, "ip4", name+".")
	if err != nil {
		h.t.Fatalf("no answer over TCP for %s: %v", name, err)
	}
	return got
}

// listener is the state and reason of one listener in GetDNSStatus; "" when it is not listed.
func (h *dnsHost) listener(kind, addr string) (state, reason string) {
	h.t.Helper()
	var rows []struct{ Kind, Address, State, Reason string }
	raw := h.dnsStatus().Status["listeners"]
	if raw == nil {
		return "", ""
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		h.t.Fatalf("the status's listeners %s: %v", raw, err)
	}
	for _, r := range rows {
		if r.Kind == kind && r.Address == addr {
			return r.State, r.Reason
		}
	}
	return "", ""
}

// starts is how many times pfB-DNS's gateway started serving.
func (h *dnsHost) starts() int { return strings.Count(h.stderr.String(), "ready upstream ") }

// noPlatformLog is the start of Core's line for a platform document it cannot read.
const noPlatformLog = "pfB-DNS: the platform document cannot be read, "

func loopbackAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

// Scenario (#4740): given a Core with no job link, when it hosts pfB-DNS, then it answers a blocked name, a forwarded name and a host
// override, over UDP and over TCP.
func TestCoreWithoutTheOutpostServesDNSOnSocketsItBindsItself(t *testing.T) {
	h, _ := startOwnCore(t, nil)
	udp := func(name string) []netip.Addr { return h.ask(name, dnsmessage.TypeA) }
	for transport, ask := range map[string]func(string) []netip.Addr{"udp": udp, "tcp": h.askTCP} {
		for name, want := range map[string]netip.Addr{"blocked.example": netip.IPv4Unspecified(), "free.example": upstreamA,
			"router.example": overrideA} {
			if got := ask(name); !slices.Equal(got, []netip.Addr{want}) {
				t.Errorf("%s over %s = %v, want [%v]", name, transport, got, want)
			}
		}
	}
}

// Scenario (#4740): given pfB-DNS serving on sockets Core bound, when a setting that moves no listener changes, then the same gateway
// serves on; when the plain DNS port changes, then it serves on the new one and the old one is free.
func TestOnlyAChangeThatMovesAListenerRestartsPfbDNSOnCoresOwnSockets(t *testing.T) {
	h, upstream := startOwnCore(t, nil)
	if got := h.starts(); got != 1 {
		t.Fatalf("pfB-DNS started %d times before any change, want 1", got)
	}

	storeOwnSettings(t, h.state, 2, map[string]any{"cacheMaxTime": 60})
	h.reconfigure()
	if got := h.starts(); got != 1 || !h.forwarded("free.example") {
		t.Fatalf("after a change that moves no listener pfB-DNS started %d times, want 1 and the same gateway serving", got)
	}

	old := h.addr
	port := freeDNSPort(t)
	storeOwnPlatform(t, h.state, port, upstream)
	h.reconfigure()
	if h.addr = lastListener(t, h.runningCore); h.addr != loopbackAddr(port) || !h.forwarded("free.example") {
		t.Fatalf("pfB-DNS serves on %s, want %s", h.addr, loopbackAddr(port))
	}
	_, oldPort, _ := net.SplitHostPort(old)
	n, _ := strconv.Atoi(oldPort)
	tcp, udp, err := dnslisten.ListenPlain("127.0.0.1", n)
	if err != nil {
		t.Fatalf("the address pfB-DNS left is not free: %v", err)
	}
	_, _ = tcp.Close(), udp.Close()
}

// Scenario (#4740): given pfB-DNS serving by dns_platform.json, when the file is gone at a settings notice, then Core says that it cannot
// be read, and the same gateway serves on by the last good document.
func TestAPlatformDocumentThatGoesMissingLeavesPfbDNSServing(t *testing.T) {
	h, _ := startOwnCore(t, nil)
	if err := os.Remove(filepath.Join(h.state, "dns_platform.json")); err != nil {
		t.Fatal(err)
	}
	h.reconfigure()
	if got := h.dnsStatus().Outcome.State; got != "serving" || h.starts() != 1 {
		t.Fatalf("without the file pfB-DNS is %q after %d starts, want the same gateway serving", got, h.starts())
	}
	if got := h.ask("router.example", dnsmessage.TypeA); !slices.Equal(got, []netip.Addr{overrideA}) {
		t.Errorf("router.example = %v, want the last good document's %v", got, overrideA)
	}
	if !strings.Contains(h.stderr.String(), noPlatformLog) {
		t.Error("Core does not say that the platform document cannot be read")
	}
}

// Scenario (#4740): given no dns_platform.json, when Core starts, then pfB-DNS serves nothing, as no acls section says whom to answer;
// once the file is there, the next platform notice has it served.
func TestWithoutAPlatformDocumentPfbDNSWaitsForOne(t *testing.T) {
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	writeSnapshot(t, filepath.Join(state, "dnsbl.snapshot"), blockingSet("blocked.example"))
	storeOwnSettings(t, state, 1, nil)
	h := &dnsHost{dir: dir, runningCore: startCore(t, dir, dnsPaths(t, dir)...)}
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), noPlatformLog) })
	if got := h.dnsStatus().Outcome.State; got != "stopped" || strings.Contains(h.stderr.String(), "starting pid") {
		t.Fatalf("without a platform document pfB-DNS is %q, want it never started", got)
	}

	upstream := fakeResolver(t)
	port := freeDNSPort(t)
	storeOwnPlatform(t, state, port, upstream)
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	waitFor(t, h.ready)
	if h.addr = lastListener(t, h.runningCore); h.addr != loopbackAddr(port) || !h.forwarded("free.example") {
		t.Errorf("pfB-DNS serves on %s, want %s", h.addr, loopbackAddr(port))
	}
}

// Scenario (#4740): given DoT's address held by another program, when pfB-DNS starts, then the status lists DoT as refused with the
// system's reason while plain DNS serves; once the address is free, the next platform notice has DoT served.
func TestAListenerCoreCannotBindIsListedWithItsReasonWhileTheRestServe(t *testing.T) {
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	addr := other.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	h, _ := startOwnCore(t, map[string]any{"dot": true, "dotPort": port, "dotInterfaces": "lo0", "dnsName": "dns.example"})

	if state, reason := h.listener("dot", addr); state != "refused" || !strings.Contains(reason, "address already in use") {
		t.Fatalf("the status has DoT on %s as %q (%q), want refused with the system's reason", addr, state, reason)
	}
	if !h.forwarded("free.example") {
		t.Fatal("plain DNS does not serve beside the refused DoT listener")
	}

	_ = other.Close()
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	waitFor(t, func() bool { state, _ := h.listener("dot", addr); return state == "listening" })
	if want := "the listeners changed (new [dot " + addr + "], gone []): restarting the gateway"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("Core's log does not say %q", want)
	}
}

// Scenario (#4740): given DoQ on the port plain DNS has, when pfB-DNS starts, then DoQ is listed as refused, and plain DNS over UDP
// answers: the two never share the socket address.
func TestDoQOnThePlainDNSPortIsRefusedAndPlainDNSAnswers(t *testing.T) {
	upstream := fakeResolver(t)
	port := freeDNSPort(t)
	h := startOwnCoreOn(t, upstream, port, map[string]any{"doq": true, "doqPort": strconv.Itoa(port), "doqInterfaces": "lo0",
		"dnsName": "dns.example"})
	if state, reason := h.listener("doq", loopbackAddr(port)); state != "refused" || !strings.Contains(reason, "address already in use") {
		t.Fatalf("the status has DoQ on plain DNS's port as %q (%q), want refused with the system's reason", state, reason)
	}
	if !h.forwarded("free.example") {
		t.Error("plain DNS over UDP does not answer")
	}
}

// tlsPEM writes a new self-signed certificate and its key to path, and returns the certificate.
func tlsPEM(t *testing.T, path string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"dns.example"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, path, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))+
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), 0o600)
	return der
}

// servedCert is the certificate DoT serves on port.
func servedCert(t *testing.T, port int) []byte {
	t.Helper()
	c, err := tls.Dial("tcp", loopbackAddr(port), &tls.Config{InsecureSkipVerify: true}) // the caller compares the certificate
	if err != nil {
		t.Fatalf("the DoT handshake: %v", err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].Raw
}

// Scenario (#4740): given DoT serving the certificate file, when the file is gone and pfB-DNS is configured twice, then Core logs the
// reason once and serves the old certificate on; when a certificate is back, then that one is served, with no restart; and when the
// file is gone again, then that is logged again, and so is a file that is there but empty.
func TestACertificateFileLostAfterTheStartIsLoggedOnceAndTheOldCertificateServed(t *testing.T) {
	pemFile := filepath.Join(scratchDir(t), "tls.pem")
	first := tlsPEM(t, pemFile)
	upstream := fakeResolver(t)
	ports := distinctPorts(t, 2)
	h := startOwnCoreOn(t, upstream, ports[0], map[string]any{"dot": true, "dotPort": strconv.Itoa(ports[1]), "dotInterfaces": "lo0",
		"dnsName": "dns.example"}, "--dns-tls-pem", pemFile)
	logged := func(reason string, want int) {
		t.Helper()
		h.reconfigure()
		h.reconfigure()
		why := "TLS certificate not handed over: " + pemFile + ": " + reason + "\n"
		if got := strings.Count(h.stderr.String(), why); got != want {
			t.Errorf("Core logged %q %d times, want %d", why, got, want)
		}
	}
	lost := func(want int) {
		t.Helper()
		if err := os.Remove(pemFile); err != nil {
			t.Fatal(err)
		}
		logged("cannot read: no such file or directory", want)
	}
	if !slices.Equal(servedCert(t, ports[1]), first) {
		t.Fatal("DoT does not serve the certificate file's certificate")
	}

	lost(1)
	if !slices.Equal(servedCert(t, ports[1]), first) {
		t.Error("without the file DoT no longer serves the certificate it had")
	}

	back := tlsPEM(t, pemFile)
	h.reconfigure()
	if !slices.Equal(servedCert(t, ports[1]), back) {
		t.Error("DoT does not serve the certificate that is back")
	}
	lost(2)
	writeFile(t, pemFile, "")
	logged("is empty", 1)
	if !slices.Equal(servedCert(t, ports[1]), back) {
		t.Error("with an empty file DoT no longer serves the certificate it had")
	}
	if got := h.starts(); got != 1 {
		t.Errorf("pfB-DNS started %d times, want 1", got)
	}
}

// Scenario (#4740): given a certificate file and DoT, DoH and DoQ on, when Core binds the listeners, then all three are served with that
// certificate; when the file is renewed, then the next platform notice has the renewed one served with no restart.
func TestCoresOwnTLSListenersServeTheCertificateFileAndItsRenewal(t *testing.T) {
	pemFile := filepath.Join(scratchDir(t), "tls.pem")
	first := tlsPEM(t, pemFile)
	upstream := fakeResolver(t)
	ports := distinctPorts(t, 4) // DoT, DoH, DoQ and plain DNS
	on := map[string]any{"dnsName": "dns.example"}
	for i, kind := range []string{"dot", "doh", "doq"} {
		on[kind], on[kind+"Port"], on[kind+"Interfaces"] = true, strconv.Itoa(ports[i]), "lo0"
	}
	h := startOwnCoreOn(t, upstream, ports[3], on, "--dns-tls-pem", pemFile)
	for i, kind := range []string{"dot", "doh", "doq"} {
		if state, reason := h.listener(kind, loopbackAddr(ports[i])); state != "listening" {
			t.Errorf("the status has %s as %q (%q), want listening", kind, state, reason)
		}
	}
	served := func() []byte { return servedCert(t, ports[0]) }
	if !slices.Equal(served(), first) {
		t.Fatal("DoT does not serve the certificate file's certificate")
	}

	renewed := tlsPEM(t, pemFile)
	wantJSON(t, h.post("PlatformChanged", `{}`), 200, `{}`)
	waitFor(t, func() bool { return slices.Equal(served(), renewed) })
	if got := h.starts(); got != 1 {
		t.Errorf("pfB-DNS started %d times, want the renewal served with no restart", got)
	}
}

// Scenario (#4740): given DoT on and no certificate that can be read, when Core binds the listeners, then it says why, and plain DNS
// serves.
func TestCoresOwnListenersSayWhyThereIsNoCertificate(t *testing.T) {
	absent, empty := filepath.Join(scratchDir(t), "absent.pem"), filepath.Join(scratchDir(t), "empty.pem")
	writeFile(t, empty, "")
	for name, c := range map[string]struct {
		flags []string
		why   string
	}{
		"no flag":     {nil, "--dns-tls-pem"},
		"empty file":  {[]string{"--dns-tls-pem", empty}, empty + ": is empty"},
		"absent file": {[]string{"--dns-tls-pem", absent}, absent + ": cannot read: no such file or directory"},
	} {
		t.Run(name, func(t *testing.T) {
			upstream := fakeResolver(t)
			ports := distinctPorts(t, 2)
			h := startOwnCoreOn(t, upstream, ports[0], map[string]any{"dot": true, "dotPort": strconv.Itoa(ports[1]), "dotInterfaces": "lo0",
				"dnsName": "dns.example"}, c.flags...)
			_, log, _ := strings.Cut(h.stderr.String(), "TLS certificate not loaded: ")
			if line, _, _ := strings.Cut(log, "\n"); !strings.Contains(line, c.why) {
				t.Errorf("the certificate's reason is %q, want it to say %q", line, c.why)
			}
			h.reconfigure()
			if got := strings.Count(h.stderr.String(), c.why); got != 1 {
				t.Errorf("the reason the start logged is in the log %d times, want once", got)
			}
			if !h.forwarded("free.example") {
				t.Error("plain DNS does not serve without a certificate")
			}
		})
	}
}
