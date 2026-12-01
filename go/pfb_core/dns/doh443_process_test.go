package dns

import (
	"net/netip"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// issue #3694, end to end: the gateway as its own process, with the Config and the control socket verb PHP uses. DDR advertises
// DoH on port 443 (no `port`) on the addresses DDRDoH443 and the address table name, and on the configured DoH port
// everywhere else. The sockets are on 127.0.0.1: the tests that bind port 443 itself are in-process (a test seam holds the
// port), these cannot.

// doh443Gateway is a gateway process with DoT and DoH on 127.0.0.1 and DDR's name set.
type doh443Gateway struct {
	gw       *gatewayProcess
	plain    netip.AddrPort
	ctl      string
	dot, doh uint16
}

// startDoH443Gateway starts it with DDR on and DDRDoH443 the addresses given.
func startDoH443Gateway(t *testing.T, doh443 ...string) *doh443Gateway {
	t.Helper()
	ports := distinctPorts(t, 3)
	path, _ := goodPEM(t)
	ctl := filepath.Join(shortTempDir(t), "run", "ctl.sock")
	gw := startGatewayProcess(t, gatewayRun{
		Config: Config{Listen: []string{"127.0.0.1"}, Port: ports[0], DoTListen: []string{"127.0.0.1"}, DoTPort: ports[1],
			DoHListen: []string{"127.0.0.1"}, DoHPort: ports[2], DNSName: ddrTarget, DDR: true, DDRDoH443: doh443},
		Paths: Paths{UnboundConf: filepath.Join(t.TempDir(), "absent"), TLSPEM: path, CtlSocket: ctl},
	})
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

// D1, D2: an address named by DDRDoH443 is advertised without the port DoH listens on; the others carry it.
func TestDDRDoH443IsPerAddress(t *testing.T) {
	cases := []struct {
		name   string
		doh443 []string
		none   bool // DoH is advertised without a port on 127.0.0.1
	}{
		{"D1 none: the configured port", nil, false},
		{"D2 the queried address", []string{"127.0.0.1"}, true},
		{"D1 another address: the configured port", []string{"127.0.0.2"}, false},
		{"D2 several addresses, the queried one among them", []string{"127.0.0.2", "127.0.0.1"}, true},
		{"D2 the same address twice is one", []string{"127.0.0.1", "127.0.0.1"}, true},
		{"D2 the IPv4-mapped spelling is the IPv4 address", []string{"::ffff:127.0.0.1"}, true},
		{"D1 an IPv6 address is not the IPv4 one", []string{"::1"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := startDoH443Gateway(t, c.doh443...)
			port := g.doh
			if c.none {
				port = 0
			}
			g.requireDoH(t, c.name, port)
		})
	}
}
