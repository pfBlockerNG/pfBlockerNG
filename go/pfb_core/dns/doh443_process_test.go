package dns

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// issue #3694, end to end: the process the rc script starts, with the flags and the control socket verb PHP uses. DDR advertises
// DoH on port 443 (no `port`) on the addresses --ddr-doh-443 and the address table name, and on the configured DoH port
// everywhere else. The sockets are on 127.0.0.1: the tests that bind port 443 itself are in-process (a test seam holds the
// port), these cannot.

// doh443Gateway is a gateway process with DoT and DoH on 127.0.0.1 and DDR's name set.
type doh443Gateway struct {
	gw       *gatewayProcess
	plain    netip.AddrPort
	ctl      string
	dot, doh uint16
}

func startDoH443Gateway(t *testing.T, extra ...string) *doh443Gateway {
	t.Helper()
	ports := distinctPorts(t, 3)
	path, _ := goodPEM(t)
	ctl := filepath.Join(shortTempDir(t), "run", "ctl.sock")
	flags := []string{
		"--listen", "127.0.0.1", "--port", fmt.Sprint(ports[0]), "--unbound-conf", filepath.Join(t.TempDir(), "absent"),
		"--dot-listen", "127.0.0.1", "--dot-port", fmt.Sprint(ports[1]),
		"--doh-listen", "127.0.0.1", "--doh-port", fmt.Sprint(ports[2]),
		"--tls-pem", path, "--ctl-socket", ctl, "--dns-name", ddrTarget,
	}
	gw := startGatewayProcess(t, append(flags, extra...))
	g := &doh443Gateway{gw: gw, ctl: ctl, dot: uint16(ports[1]), doh: uint16(ports[2])}
	g.plain = listenAddr(t, gw.waitLine("listening udp+tcp "))
	gw.waitLine("listening dot ")
	gw.waitLine("listening doh ")
	gw.waitLine("ready upstream ")
	return g
}

// records is what DDR designates on 127.0.0.1: DoH with the port given (0: none, as 443 is advertised), then DoT.
func (g *doh443Gateway) records(dohPort uint16) ddrWant {
	return ddrWant{
		svcb:       []ddrSVCB{ddrDoHRec(ddrFQDN, dohPort, "127.0.0.1", ddrDoHPath), ddrDoTRec(ddrFQDN, g.dot, "127.0.0.1")},
		additional: []string{ddrAddrRR(ddrFQDN, "127.0.0.1")},
	}
}

func (g *doh443Gateway) requireDoH(t *testing.T, when string, dohPort uint16) {
	t.Helper()
	query := ddrQuery(t, 0x3694, ddrAsk, dnsmessage.TypeSVCB, 0)
	t.Log(when)
	requireDDR(t, query, udpQuery(t, g.plain, query), g.records(dohPort))
}

// D1, D2: an address named by --ddr-doh-443 is advertised without the port DoH listens on; the others carry it.
func TestDDRDoH443FlagIsPerAddress(t *testing.T) {
	cases := []struct {
		name  string
		flags []string
		none  bool // DoH is advertised without a port on 127.0.0.1
	}{
		{"D1 no flag: the configured port", nil, false},
		{"D2 the queried address", []string{"--ddr-doh-443", "127.0.0.1"}, true},
		{"D1 another address: the configured port", []string{"--ddr-doh-443", "127.0.0.2"}, false},
		{"D2 several addresses, the queried one among them", []string{"--ddr-doh-443", "127.0.0.2", "--ddr-doh-443", "127.0.0.1"}, true},
		{"D2 the same address twice is one", []string{"--ddr-doh-443", "127.0.0.1", "--ddr-doh-443", "127.0.0.1"}, true},
		{"D2 the IPv4-mapped spelling is the IPv4 address", []string{"--ddr-doh-443", "::ffff:127.0.0.1"}, true},
		{"D1 an IPv6 address is not the IPv4 one", []string{"--ddr-doh-443", "::1"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := startDoH443Gateway(t, append([]string{"--ddr"}, c.flags...)...)
			port := g.doh
			if c.none {
				port = 0
			}
			g.requireDoH(t, c.name, port)
		})
	}
}
