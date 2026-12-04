package main

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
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
 "resolver":{"moved":true,"port":"53","backendPort":"5353","loopback":"127.0.0.1"},
 "system":{"hostname":"fw","domain":"home.arpa","servers":[{"address":"192.0.2.53","host":"dns.example"}],"dynamicServers":["198.51.100.53"],"allowOverride":false},
 "domainOverrides":[{"domain":"Corp.Example.","address":"10.0.0.53@5300","tls":false}]}`

// Scenario (#4303): Standalone serves while pfBlockerNG and pfB-DNS are on; otherwise a Resolver moved off its port is served (the
// moved Resolver answers no client itself), without DNSBL once a switch is off, until a restore that puts it back says so.
func TestPfbDNSServesStandaloneByItsSwitchesAndAMovedResolverUntilItsRestore(t *testing.T) {
	on := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan"}), pfbDNS: true, dnsbl: true, enabled: true}
	f := factsOf(t, lanFacts)
	if c, _ := dnsConfigOf(on, f); c == nil || c.NoModule {
		t.Fatalf("Unbound mode, every switch on, the Resolver moved: %+v, want served with DNSBL", c)
	}
	for name, in := range map[string]dnsInputs{
		"pfBlockerNG off": {pfbdns: on.pfbdns, pfbDNS: true, dnsbl: true},
		"pfB-DNS off":     {pfbdns: on.pfbdns, enabled: true, dnsbl: true},
	} {
		if c, _ := dnsConfigOf(in, f); c == nil || !c.NoModule {
			t.Errorf("%s with the Resolver still moved: %+v, want it served without DNSBL until the restore", name, c)
		}
	}
	f.Resolver.Restoring = true
	if c, _ := dnsConfigOf(on, f); c != nil {
		t.Error("a restore under way: pfB-DNS serves, and the restored Resolver would collide with it")
	}
	f.Resolver.Restoring, f.Resolver.Moved = false, false
	if c, _ := dnsConfigOf(on, f); c != nil {
		t.Error("Unbound mode with the Resolver on its own port serves: it would collide with it")
	}
	standalone := on
	standalone.pfbdns = pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone"})
	if c, _ := dnsConfigOf(standalone, f); c == nil || c.Unbound != "" {
		t.Errorf("Standalone with the Resolver not moved: %+v, want it served with no Unbound", c)
	}
	standalone.pfbDNS = false
	if c, _ := dnsConfigOf(standalone, f); c != nil {
		t.Errorf("Standalone with pfB-DNS off and nothing moved: %+v, want off (Unbound comes back)", c)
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
// then Quad9, Cloudflare and Google; Standalone forwards to the System servers or the custom list over the Transport (#4410: Encrypted).
func TestTheForwardingFollowsTheModeTheServersAndTheTransport(t *testing.T) {
	f := factsOf(t, lanFacts)
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "transport": "encrypted"}), pfbDNS: true, enabled: true}
	c, _ := dnsConfigOf(in, f)
	names := func(list []forward.Server) []string {
		var out []string
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	got := names(c.Forward.Fallback)
	if !c.Forward.Unbound || len(got) != 10 || got[0] != "encrypted://192.0.2.53#dns.example" || got[1] != "encrypted://9.9.9.9#dns.quad9.net" ||
		got[4] != "encrypted://1.1.1.1#cloudflare-dns.com" || got[7] != "encrypted://8.8.8.8#dns.google" {
		t.Errorf("Unbound mode, override not allowed: fallback %v", got)
	}
	f.System.AllowOverride = true
	in.pfbdns["transport"] = "normal" // Encrypted leaves the learned servers out (#4410)
	c, _ = dnsConfigOf(in, f)
	in.pfbdns["transport"] = "encrypted"
	if got := names(c.Forward.Fallback); got[1] != "udp://198.51.100.53:53" {
		t.Errorf("override allowed: fallback %v, want the learned server second", got)
	}
	if len(c.Forward.Domains) != 1 || c.Forward.Domains[0].Domain != "corp.example" ||
		c.Forward.Domains[0].Servers[0] != (forward.Server{Transport: forward.UDP, Addr: netip.MustParseAddrPort("10.0.0.53:5300")}) {
		t.Errorf("domain routes %+v, want corp.example to 10.0.0.53:5300 over UDP", c.Forward.Domains)
	}

	in.pfbdns = pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone", "servers": "custom", "transport": "encrypted",
		"customServers": "9.9.9.9 dns.quad9.net\nhttps://dns.example/q\n[2001:db8::1]:8443\nnot an entry at all", "cacheMaxTime": int64(120), "cacheSize": int64(50)})
	c, _ = dnsConfigOf(in, f)
	if got := names(c.Forward.Servers); !slices.Equal(got, []string{"encrypted://9.9.9.9#dns.quad9.net", "encrypted://dns.example", "encrypted://[2001:db8::1]:8443"}) ||
		c.Forward.Servers[1].Path != "/q" || c.Forward.Unbound || c.Forward.CacheMax.Seconds() != 120 || c.Forward.CacheSize != 50 {
		t.Errorf("Standalone custom Encrypted: servers %v (%+v), cache %v/%d", got, c.Forward.Servers, c.Forward.CacheMax, c.Forward.CacheSize)
	}
	in.pfbdns["servers"] = "system"
	c, _ = dnsConfigOf(in, f)
	if got := names(c.Forward.Servers); !slices.Equal(got, []string{"encrypted://192.0.2.53#dns.example"}) {
		t.Errorf("Standalone System, Encrypted: %v", got)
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
	lease := func(name, addr string) local.Lease {
		return local.Lease{Hostname: name, Addr: netip.MustParseAddr(addr)}
	}
	var got []string
	for _, r := range f.localRecords([]string{"192.168.1.1"}, []local.Lease{lease("laptop", "192.168.1.50"), lease("www.bank.example", "192.168.1.66"),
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

// Scenario (#4303): Standalone with no upstream to forward to does not take over: it warns, and Unbound keeps answering (or keeps
// serving a moved Resolver in Unbound mode). A System server that is pfB-DNS itself (loopback, an address it listens on) is dropped
// with a warning in both modes: it would forward to itself.
func TestStandaloneNeedsAnUpstreamAndNeverForwardsToItself(t *testing.T) {
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{"interfaces": "lan", "mode": "standalone"}), pfbDNS: true, enabled: true}
	f := factsOf(t, lanFacts)
	if c, _ := dnsConfigOf(in, f); c == nil || c.Unbound != "" || len(c.Forward.Servers) != 1 {
		t.Fatalf("before: Standalone with a System server: %+v, want it served forwarding to it", c)
	}
	f.System.Servers = nil
	c, warnings := dnsConfigOf(in, f)
	if c == nil || c.Unbound != "127.0.0.1:5353" || len(warnings) != 1 {
		t.Errorf("Standalone with no server, the Resolver moved: %+v %q, want Unbound mode served and one warning", c, warnings)
	}
	f.Resolver.Moved = false
	if c, warnings := dnsConfigOf(in, f); c != nil || len(warnings) != 1 {
		t.Errorf("Standalone with no server: %+v %q, want not served (Unbound answers) and one warning", c, warnings)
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

// A custom DoH URL whose port is not 1-65535 is refused, never wrapped into another port.
func TestACustomDoHURLWithAPortOutOfRangeIsRefused(t *testing.T) {
	for _, line := range []string{"https://192.0.2.1:65589/dns-query", "https://dns.example:70000/dns-query", "https://dns.example:0/dns-query"} {
		if s, ok := customServer(forward.Encrypted, line); ok {
			t.Errorf("%s: taken as %+v, want refused", line, s)
		}
	}
	if s, ok := customServer(forward.Encrypted, "https://dns.example:8443/dns-query"); !ok || s.DoHPort != 8443 {
		t.Errorf("a valid port: %+v %v, want port 8443", s, ok)
	}
}
