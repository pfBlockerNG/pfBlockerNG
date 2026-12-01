package dns

import (
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// requireIPv6Loopback skips the test on a host without IPv6 loopback, as the readiness test does.
func requireIPv6Loopback(t *testing.T) {
	t.Helper()
	held, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback on this host: %v", err)
	}
	_ = held.Close()
}

// dotRun is a gateway on 127.0.0.1 with DoT on the addresses given, on ports the kernel picks.
func dotRun(pem string, dot ...string) gatewayRun {
	return gatewayRun{Config: Config{Listen: []string{"127.0.0.1"}, DoTListen: dot},
		Paths: Paths{UnboundConf: "/nonexistent/unbound.conf", TLSPEM: pem}}
}

// Each DoTListen address gets one DoT listener, in the order given.
func TestDoTListenAddressesAreBoundInOrder(t *testing.T) {
	requireIPv6Loopback(t)
	path, _ := goodPEM(t)
	gw := startGatewayProcess(t, dotRun(path, "127.0.0.1", "::1"))
	gw.waitLine("ready upstream ") // the listening lines come before it: all of them are logged by now
	var got []netip.AddrPort
	for _, line := range strings.Split(gw.logText(), "\n") {
		if strings.HasPrefix(line, "listening dot ") {
			got = append(got, listeningAddr(t, line, "dot"))
		}
	}
	if len(got) != 2 || got[0].Addr() != netip.MustParseAddr("127.0.0.1") || got[1].Addr() != netip.MustParseAddr("::1") {
		t.Fatalf("DoT listens on %v, want 127.0.0.1 then [::1], one listener each: the order of DoTListen", got)
	}
}

// DoT is bound on the DoTListen addresses only: the plain DNS address gets no DoT listener.
func TestDoTBindsOnlyTheDoTListenAddresses(t *testing.T) {
	requireIPv6Loopback(t)
	path, m := goodPEM(t)
	gw := startGatewayProcess(t, dotRun(path, "::1"))
	gw.waitLine("listening udp+tcp ")
	dot := listeningAddr(t, gw.waitLine("listening dot "), "dot")
	gw.waitLine("ready upstream ")
	if dot.Addr() != netip.MustParseAddr("::1") {
		t.Fatalf("DoT listens on %s, want [::1] from DoTListen", dot)
	}
	if n := strings.Count(gw.logText(), "listening dot "); n != 1 {
		t.Fatalf("want exactly one DoT listener, got %d:\n%s", n, gw.logText())
	}
	conn, err := tls.Dial("tcp6", dot.String(), m.clientConfig())
	if err != nil {
		t.Fatalf("DoT handshake on %s: %v", dot, err)
	}
	_ = conn.Close()
}

// A DoTListen value that is not an IP address is logged and skipped; the gateway still becomes ready.
func TestDoTListenThatIsNotAnAddressIsSkipped(t *testing.T) {
	path, _ := goodPEM(t)
	gw := startGatewayProcess(t, dotRun(path, "nonsense"))
	gw.waitLine("ready upstream ")
	if !strings.Contains(gw.logText(), "cannot listen on nonsense:0") {
		t.Fatalf("the bad DoTListen value is not logged:\n%s", gw.logText())
	}
	if strings.Contains(gw.logText(), "listening dot") {
		t.Fatalf("DoT reported listening on a bad address:\n%s", gw.logText())
	}
}
