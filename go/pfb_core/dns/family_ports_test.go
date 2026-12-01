package dns

import (
	"net"
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

func TestIPv6TransportPortsBindIndependently(t *testing.T) {
	for _, kind := range []string{"dot", "doh", "doq"} {
		t.Run(kind, func(t *testing.T) {
			v4, v6 := freePort(t), freePort(t)
			c := Config{Listen: []string{"127.0.0.1"}}
			hosts := []string{"127.0.0.1", "::1"}
			switch kind {
			case "dot":
				c.DoTListen, c.DoTPort, c.DoTPort6 = hosts, v4, v6
			case "doh":
				c.DoHListen, c.DoHPort, c.DoHPort6 = hosts, v4, v6
			case "doq":
				c.DoQListen, c.DoQPort, c.DoQPort6 = hosts, v4, v6
			}
			cfg := (&Gateway{}).config(&c, decider.Options{}, nil)
			secure := bindTLS(cfg, t.Logf, map[string]string{})
			defer secure.close()
			var got []netip.AddrPort
			switch kind {
			case "dot":
				for _, ln := range secure.dot {
					got = append(got, ln.Addr().(*net.TCPAddr).AddrPort())
				}
			case "doh":
				for _, ln := range secure.doh {
					got = append(got, ln.Addr().(*net.TCPAddr).AddrPort())
				}
			case "doq":
				for _, ln := range secure.doq {
					got = append(got, ln.LocalAddr().(*net.UDPAddr).AddrPort())
				}
			}
			if len(got) != 2 || got[0].Port() != uint16(v4) || got[1].Port() != uint16(v6) {
				t.Fatalf("%s listeners %v, want IPv4 :%d and IPv6 :%d", kind, got, v4, v6)
			}
		})
	}
}
