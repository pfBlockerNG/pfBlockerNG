package main

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// pfbdnsValues is the pfbdns projection's defaults with over on top.
func pfbdnsValues(over map[string]any) map[string]any {
	values := map[string]any{}
	for _, p := range settings.Production().Projections {
		if p.ID == "pfbdns" {
			for _, f := range p.Fields {
				values[f.Name] = f.Default
			}
		}
	}
	for k, v := range over {
		values[k] = v
	}
	return values
}

func factsOf(t *testing.T, doc string) *dnsFacts {
	t.Helper()
	f := &dnsFacts{}
	if err := json.Unmarshal([]byte(doc), f); err != nil {
		t.Fatal(err)
	}
	return f
}

const lanFacts = `{"interfaces":{"lan":{"state":"up","addresses":["192.168.1.1","fe80::1%em1","fd00::1"]},"opt1":{"state":"down","addresses":["10.9.9.1"]},
 "lo0":{"state":"up","addresses":["127.0.0.1"]}},
 "carriers":[{"description":"LAN","addresses":["192.168.1.1","fd00::1"]}],
 "resolver":{"enabled":true,"port":"53","backendPort":"5353","loopback":"127.0.0.1"},
 "system":{"hostname":"fw","domain":"home.arpa","servers":[{"address":"192.0.2.53","host":"dns.example"}],"dynamicServers":["198.51.100.53"],"allowOverride":false},
 "domainOverrides":[{"domain":"Corp.Example.","address":"10.0.0.53@5300","tls":false}]}`

// Scenario (#4303): pfB-DNS serves by its switches in both modes, and config.xml never records the takeover. Unbound mode serves
// while pfBlockerNG and pfB-DNS are on and the Resolver is enabled (the Outpost moves the Resolver off its port at runtime);
// Standalone serves while pfBlockerNG and pfB-DNS are on. Either one off, or a disabled Resolver in Unbound mode, leaves Unbound
// on its port.
func TestPfbDNSServesByItsSwitchesInEitherMode(t *testing.T) {
	on := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan"}), pfbDNS: true, dnsbl: true, enabled: true}
	f := factsOf(t, lanFacts)
	if c, _ := dnsConfigOf(on, f); c == nil || c.NoModule || c.Unbound != "127.0.0.1:5353" {
		t.Fatalf("Unbound mode, every switch on, the Resolver enabled: %+v, want served with DNSBL, forwarding to Unbound's backend", c)
	}
	for name, in := range map[string]dnsInputs{
		"pfBlockerNG off": {pfbdns: on.pfbdns, pfbDNS: true, dnsbl: true},
		"pfB-DNS off":     {pfbdns: on.pfbdns, enabled: true, dnsbl: true},
	} {
		if c, _ := dnsConfigOf(in, f); c != nil {
			t.Errorf("Unbound mode, %s: %+v, want off (Unbound keeps its port)", name, c)
		}
	}
	if c, _ := dnsConfigOf(on, factsOf(t, strings.Replace(lanFacts, `"enabled":true`, `"enabled":false`, 1))); c != nil {
		t.Errorf("Unbound mode with the Resolver disabled: %+v, want off (there is no Unbound to move aside)", c)
	}
	standalone := on
	standalone.pfbdns = pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone"})
	if c, _ := dnsConfigOf(standalone, f); c == nil || c.Unbound != "" {
		t.Errorf("Standalone: %+v, want it served with no Unbound", c)
	}
	standalone.pfbDNS = false
	if c, _ := dnsConfigOf(standalone, f); c != nil {
		t.Errorf("Standalone with pfB-DNS off: %+v, want off (Unbound comes back)", c)
	}
}

// Scenario: plain DNS listens on the list's interfaces that are up (usable addresses only) and on loopback; DNSBL off is no module.
func TestThePlainListenersAreTheUpInterfacesUsableAddressesAndLoopback(t *testing.T) {
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan, opt1 nosuch"}), pfbDNS: true, enabled: true, replyLogging: true}
	c, warnings := dnsConfigOf(in, factsOf(t, lanFacts))
	if want := []string{"192.168.1.1", "fd00::1", "127.0.0.1", "::1"}; !slices.Equal(c.Listen, want) || c.Port != 53 {
		t.Errorf("Listen %v port %d, want %v on 53", c.Listen, c.Port, want)
	}
	if len(warnings) != 2 {
		t.Errorf("warnings %q: want one for the interface that is down and one for the unknown one", warnings)
	}
	if !c.NoModule || !c.ReplyLog || c.Unbound != "127.0.0.1:5353" {
		t.Errorf("DNSBL off: NoModule %t ReplyLog %t Unbound %q, want no module, the reply log, Unbound's backend", c.NoModule, c.ReplyLog, c.Unbound)
	}
}

// Scenario (#4298 comment 7303607216): Unbound mode falls back to the System servers, the learned ones only when they may override,
// then Quad9, Cloudflare and Google; Standalone forwards to the System servers or the custom rows, each over its own transport (#4410).
func TestTheForwardingFollowsTheModeTheServersAndTheTransport(t *testing.T) {
	f := factsOf(t, lanFacts)
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": "dot"}), pfbDNS: true, enabled: true}
	c, _ := dnsConfigOf(in, f)
	names := func(list []forward.Server) []string {
		var out []string
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	got := names(c.Forward.Fallback)
	if !c.Forward.Unbound || len(got) != 10 || got[0] != "dot://192.0.2.53:853#dns.example" || got[1] != "dot://9.9.9.9:853#dns.quad9.net" ||
		got[4] != "dot://1.1.1.1:853#cloudflare-dns.com" || got[7] != "dot://8.8.8.8:853#dns.google" {
		t.Errorf("Unbound mode, override not allowed: fallback %v", got)
	}
	f.System.AllowOverride = true
	in.pfbdns["transport"] = "normal" // an encrypted System transport leaves the learned servers out (#4410)
	c, _ = dnsConfigOf(in, f)
	in.pfbdns["transport"] = "dot"
	if got := names(c.Forward.Fallback); got[1] != "udp://198.51.100.53:53" {
		t.Errorf("override allowed: fallback %v, want the learned server second", got)
	}
	if len(c.Forward.Domains) != 1 || c.Forward.Domains[0].Domain != "corp.example" ||
		c.Forward.Domains[0].Servers[0] != (forward.Server{Transport: forward.UDP, Addr: netip.MustParseAddrPort("10.0.0.53:5300")}) {
		t.Errorf("domain routes %+v, want corp.example to 10.0.0.53:5300 over UDP", c.Forward.Domains)
	}

	in.pfbdns = pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone", "servers": "custom", "transport": "dot",
		"customServers": "dot 9.9.9.9 dns.quad9.net\nauto dns.example:8443\nnormal 2001:db8::1\nnot an entry at all", "cacheMaxTime": int64(120), "cacheSize": int64(50)})
	c, _ = dnsConfigOf(in, f)
	if got := names(c.Forward.Servers); !slices.Equal(got, []string{"dot://9.9.9.9:853#dns.quad9.net", "auto://dns.example:8443", "udp://[2001:db8::1]:53"}) ||
		c.Forward.Servers[1].DoHPort != 8443 || c.Forward.Unbound || c.Forward.CacheMax.Seconds() != 120 || c.Forward.CacheSize != 50 {
		t.Errorf("Standalone custom rows: servers %v (%+v), cache %v/%d", got, c.Forward.Servers, c.Forward.CacheMax, c.Forward.CacheSize)
	}
	in.pfbdns["servers"] = "system"
	c, _ = dnsConfigOf(in, f)
	if got := names(c.Forward.Servers); !slices.Equal(got, []string{"dot://192.0.2.53:853#dns.example"}) {
		t.Errorf("Standalone System, DoT: %v", got)
	}
}

// Scenario (#6528): with unboundFallback off, Unbound mode has no fallback server and asks no public server for a server's address, DNS >
// Status has no server to check, and a domain override keeps its own servers. Standalone does not read the setting.
func TestUnboundModeWithoutItsFallbackHasNoServerButTheDomainOverrides(t *testing.T) {
	f := factsOf(t, lanFacts)
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "unboundFallback": false}), pfbDNS: true, enabled: true}
	c, _ := dnsConfigOf(in, f)
	if !c.Forward.Unbound || len(c.Forward.Fallback) != 0 || len(c.Forward.Domains) != 1 {
		t.Errorf("Unbound mode: Unbound %t, fallback %v, domains %v; want Unbound, no fallback and the one override", c.Forward.Unbound, c.Forward.Fallback, c.Forward.Domains)
	}
	system := netip.MustParseAddrPort("192.0.2.53:53")
	if !slices.Equal(c.Forward.Bootstrap, []netip.AddrPort{system}) {
		t.Errorf("Unbound mode: bootstrap %v, want the System server alone", c.Forward.Bootstrap)
	}
	if servers, _ := f.serversToCheck(in); len(servers) != 0 {
		t.Errorf("DNS > Status checks %v, want nothing", servers)
	}
	in.pfbdns["mode"] = "standalone"
	c, _ = dnsConfigOf(in, f)
	if len(c.Forward.Servers) != 1 || len(c.Forward.Bootstrap) != 4 {
		t.Errorf("Standalone: servers %v, bootstrap %v; want the System server, and three public ones after it to ask for an address", c.Forward.Servers, c.Forward.Bootstrap)
	}
	in.pfbDNS = false // DNS > General still checks a row, by the stored mode
	if _, boot := f.serversToCheck(in); len(boot) != 4 {
		t.Errorf("Standalone, not served: bootstrap %v, want the same four", boot)
	}
}

// Scenario (#4357): the system's domain is the network's own when the platform says so, in either mode.
func TestTheSystemsDomainIsTheNetworksOwnOnlyWhenThePlatformSaysSo(t *testing.T) {
	for facts, want := range map[string]string{lanFacts: "", strings.Replace(lanFacts, `"domain":"home.arpa"`, `"domain":"Corp.Example.","domainLocal":true`, 1): "corp.example"} {
		for _, mode := range []string{"unbound", "standalone"} {
			c, _ := dnsConfigOf(dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "mode": mode}), pfbDNS: true, enabled: true}, factsOf(t, facts))
			if c.Forward.LocalDomain != want {
				t.Errorf("%s mode: the domain answered here is %q, want %q", mode, c.Forward.LocalDomain, want)
			}
		}
	}
}

// Scenario (#4298 section 2): the local records are the host overrides and their aliases, the static mappings, the router's own
// name on the addresses plain DNS listens on, and the leases, a bare lease name under the system's domain.
func TestTheLocalRecordsComeFromTheOverridesMappingsRouterAndLeases(t *testing.T) {
	f := factsOf(t, `{"system":{"hostname":"fw","domain":"home.arpa"},
	 "hostOverrides":[{"host":"nas","domain":"home.arpa","addresses":["192.168.1.10"],"aliases":[{"host":"files","domain":"home.arpa"}]}],
	 "staticMaps":[{"hostname":"printer","domain":"","address":"192.168.1.20"}]}`)
	var got []string
	for _, r := range f.localRecords([]string{"192.168.1.1"}, nil) {
		got = append(got, r.Name+"="+r.Addrs[0].String())
	}
	want := []string{"nas.home.arpa=192.168.1.10", "files.home.arpa=192.168.1.10", "printer.home.arpa=192.168.1.20", "fw.home.arpa=192.168.1.1"}
	if !slices.Equal(got, want) {
		t.Errorf("records %v, want %v", got, want)
	}
}

// Scenario (#4303): a DHCP client cannot take over a name: a lease names a host under the system's domain only (a dotted name
// elsewhere is dropped), and never one a host override, a static mapping or the router itself already holds.
func TestALeaseNamesOnlyAFreeHostUnderTheSystemDomain(t *testing.T) {
	f := factsOf(t, `{"system":{"hostname":"fw","domain":"home.arpa"},
	 "hostOverrides":[{"host":"nas","domain":"home.arpa","addresses":["192.168.1.10"]}],
	 "staticMaps":[{"hostname":"printer","domain":"","address":"192.168.1.20"}]}`)
	lease := func(name, addr string) platform.Lease { return platform.Lease{Hostname: name, Address: addr} }
	var got []string
	for _, r := range f.localRecords([]string{"192.168.1.1"}, []platform.Lease{lease("laptop", "192.168.1.50"), lease("www.bank.example", "192.168.1.66"),
		lease("nas", "192.168.1.67"), lease("FW", "192.168.1.68"), lease("printer.home.arpa.", "192.168.1.69"), lease("phone.Home.Arpa", "192.168.1.51"),
		lease("evilhome.arpa", "192.168.1.70"), lease("laptop", "fd00::50")}) {
		got = append(got, r.Name+"="+r.Addrs[0].String())
	}
	want := []string{"nas.home.arpa=192.168.1.10", "printer.home.arpa=192.168.1.20", "fw.home.arpa=192.168.1.1",
		"laptop.home.arpa=192.168.1.50", "phone.Home.Arpa=192.168.1.51", "laptop.home.arpa=fd00::50"}
	if !slices.Equal(got, want) {
		t.Errorf("records %v, want %v", got, want)
	}
}

// Scenario (#6542, #4303): the check that keeps a lease off a configured name reads both as the table of the local records does: without the
// spaces around a name, which an edited config.xml or a lease can have, and with only the ASCII letters in either case (RFC 4343; the
// first letter of "\u212aiosk" is the Kelvin sign). A lease without a name does not get the domain's own.
func TestALeaseIsComparedWithTheConfiguredNamesAsTheTableReadsThem(t *testing.T) {
	f := factsOf(t, `{"system":{"hostname":"fw","domain":"home.arpa "},
	 "hostOverrides":[{"host":" nas","domain":"home.arpa","addresses":["192.168.1.10"]},{"host":"\u212aiosk","domain":"home.arpa","addresses":["192.168.1.11"]}],
	 "staticMaps":[{"hostname":"printer\t","domain":"","address":"192.168.1.20"}]}`)
	lease := func(name, addr string) platform.Lease { return platform.Lease{Hostname: name, Address: addr} }
	var got []string
	for _, r := range f.localRecords([]string{"192.168.1.1"}, []platform.Lease{lease("nas", "192.168.1.66"), lease(" fw", "192.168.1.67"),
		lease("printer", "192.168.1.68"), lease(" pc", "192.168.1.50"), lease("kiosk", "192.168.1.51"),
		lease(" tv.home.arpa", "192.168.1.52"), lease(" ", "192.168.1.69"), lease(".", "192.168.1.70")}) {
		got = append(got, r.Name+"="+r.Addrs[0].String())
	}
	want := []string{"nas.home.arpa=192.168.1.10", "\u212aiosk.home.arpa=192.168.1.11", "printer.home.arpa=192.168.1.20", "fw.home.arpa=192.168.1.1",
		"pc.home.arpa=192.168.1.50", "kiosk.home.arpa=192.168.1.51", "tv.home.arpa=192.168.1.52"}
	if !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
}

// Scenario (#4303, #4672): Standalone with no upstream to forward to serves through Unbound, with a warning. A System server that is pfB-DNS itself (loopback, an address it listens on) is dropped
// with a warning in both modes: it would forward to itself.
func TestStandaloneNeedsAnUpstreamAndNeverForwardsToItself(t *testing.T) {
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone"}), pfbDNS: true, enabled: true}
	f := factsOf(t, lanFacts)
	if c, _ := dnsConfigOf(in, f); c == nil || c.Unbound != "" || len(c.Forward.Servers) != 1 {
		t.Fatalf("before: Standalone with a System server: %+v, want it served forwarding to it", c)
	}
	f.System.Servers = nil
	c, warnings := dnsConfigOf(in, f)
	if c == nil || c.Unbound != "127.0.0.1:5353" || !c.Forward.Unbound || len(warnings) != 1 {
		t.Errorf("Standalone with no server: %+v %q, want it served through Unbound and one warning", c, warnings)
	}

	f = factsOf(t, strings.Replace(lanFacts, `"servers":[`, `"servers":[{"address":"127.0.0.1"},{"address":"192.168.1.1"},`, 1))
	c, warnings = dnsConfigOf(in, f)
	if len(c.Forward.Servers) != 1 || c.Forward.Servers[0].Addr.Addr().String() != "192.0.2.53" || len(warnings) != 2 {
		t.Errorf("Standalone with loopback and its own address listed: servers %v warnings %q, want 192.0.2.53 alone and two warnings",
			c.Forward.Servers, warnings)
	}
	in.pfbdns["mode"] = "unbound"
	c, _ = dnsConfigOf(in, f)
	for _, s := range c.Forward.Fallback {
		if a := s.Addr.Addr().String(); a == "127.0.0.1" || a == "192.168.1.1" {
			t.Errorf("Unbound mode falls back to %s: pfB-DNS itself", a)
		}
	}
}

// Scenario (#3849): a description that is no safe label owns no address, so the next interface that carries it labels it; loopback
// is Localhost; in VIP-only mode the DNS Name answers with the VIP pair on every served address, loopback included.
func TestListenerLabelsSkipUnsafeDescriptionsAndVIPOnlyNamesAnswerWithTheVIPPair(t *testing.T) {
	f := factsOf(t, `{"carriers":[{"description":"LAN\u0085x","addresses":["192.0.2.1"]},{"description":"日本","addresses":["192.0.2.1","198.51.100.1"]}],
	 "resolverVips":[{"address":"192.0.2.53","id":"_vip1"},{"address":"2001:db8::53","id":"_vip2"}]}`)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	want := []string{"127.0.0.1=" + b64("Localhost"), "::1=" + b64("Localhost"), "192.0.2.1=" + b64("日本"), "198.51.100.1=" + b64("日本")}
	if got := f.listenerInfo(); !slices.Equal(got, want) {
		t.Errorf("labels %v, want %v", got, want)
	}
	s := pfbSettings(pfbdnsValues(map[string]any{"vipOnly": true, "dnsName": "fw.example.lan"}))
	pair := "192.0.2.53,2001:db8::53"
	got := f.nameAnswers(s, []string{"192.0.2.53", "2001:db8::53"}, nil)
	if want := []string{"192.0.2.53=" + pair, "2001:db8::53=" + pair, "127.0.0.1=" + pair, "::1=" + pair}; !slices.Equal(got, want) {
		t.Errorf("VIP-only name answers %v, want %v", got, want)
	}
}

// Scenario (#5728): pfB-DNS serves with the concurrency limits of its settings, whose defaults are the limits it had as constants.
func TestTheConcurrencyLimitsAreTheSettings(t *testing.T) {
	limits := func(over map[string]any) dns.Limits {
		over["interfaces"] = "lan"
		c, _ := dnsConfigOf(dnsInputs{pfbdns: pfbdnsValues(over), pfbDNS: true, enabled: true}, factsOf(t, lanFacts))
		return c.Limits
	}
	if got, want := limits(map[string]any{}), (dns.Limits{UDPQueries: 512, TCPQueries: 512, MuxQueries: 512, TCPConns: 128, DoHConns: 128,
		DoQConns: 128, ConnQueries: 32, Idle: 30 * time.Second}); got != want {
		t.Errorf("the default settings: %+v, want %+v", got, want)
	}
	got := limits(map[string]any{"udpQueries": int64(21), "tcpQueries": int64(22), "dohDoqQueries": int64(23), "tcpConnections": int64(24),
		"dohConnections": int64(25), "doqConnections": int64(26), "connectionQueries": int64(27), "idleTimeout": int64(28)})
	if want := (dns.Limits{UDPQueries: 21, TCPQueries: 22, MuxQueries: 23, TCPConns: 24, DoHConns: 25, DoQConns: 26, ConnQueries: 27,
		Idle: 28 * time.Second}); got != want {
		t.Errorf("the settings changed: %+v, want %+v", got, want)
	}
}
