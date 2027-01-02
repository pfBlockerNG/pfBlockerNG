package main

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/pinhole"
)

// dnsFacts is the platform's data pfB-DNS is configured from: the platform document's facts (#4448).
type dnsFacts struct {
	dnslisten.Facts
}

var dnsLoopback = dnslisten.Loopback

// publicFallback is the end of Unbound mode's fallback chain (#4298): Quad9, then Cloudflare, then Google.
var publicFallback = []struct {
	addrs []string
	host  string
}{
	{[]string{"9.9.9.9", "149.112.112.112", "2620:fe::fe"}, "dns.quad9.net"},
	{[]string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"}, "cloudflare-dns.com"},
	{[]string{"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"}, "dns.google"},
}

// dnsInputs are the settings dnsConfigOf reads: the pfbdns projection, the dns projection's switch and reply logging, the DNSBL's
// and the package's switches.
type dnsInputs struct {
	pfbdns       map[string]any
	pfbDNS       bool // dns.pfbDnsEnabled
	replyLogging bool // dns.replyLogging
	dnsbl        bool // policy/dnsbl.enabled
	enabled      bool // maintenance.enabled: pfBlockerNG is on
}

// listen is what the listen plan (dnslisten.PlanOf) reads of in.
func (in dnsInputs) listen() dnslisten.Inputs {
	return dnslisten.Inputs{PfbDNS: dnslisten.Settings(in.pfbdns), On: in.pfbDNS, Enabled: in.enabled}
}

// dnsConfigOf is what pfB-DNS serves for in and f, nil when it is off, and the warnings about what it leaves out. Its listeners
// are dnslisten's, which the Outpost binds, or Core itself without one.
func dnsConfigOf(in dnsInputs, f *dnsFacts) (*dns.Config, []string) {
	s := pfbSettings(in.pfbdns)
	p, warnings := dnslisten.PlanOf(in.listen(), &f.Facts)
	if p == nil {
		return nil, warnings
	}
	c := &dns.Config{Port: p.Port, Listen: p.Listen, Listen53: p.Listen53, DoTListen: p.DoTListen, DoTListen853: p.DoTListen853,
		DoHListen: p.DoHListen, DoHListen443: p.DoHListen443, DoQListen: p.DoQListen, DoQListen853: p.DoQListen853,
		DoTPort: p.DoTPort, DoHPort: p.DoHPort, DoQPort: p.DoQPort, DoTPort6: p.DoTPort6, DoHPort6: p.DoHPort6, DoQPort6: p.DoQPort6}
	c.Limits = dns.Limits{UDPQueries: int(s.int("udpQueries")), TCPQueries: int(s.int("tcpQueries")), MuxQueries: int(s.int("dohDoqQueries")),
		TCPConns: int(s.int("tcpConnections")), DoHConns: int(s.int("dohConnections")), DoQConns: int(s.int("doqConnections")),
		ConnQueries: int(s.int("connectionQueries")), Idle: time.Duration(s.int("idleTimeout")) * time.Second}
	if p.TLS["doh"] {
		for _, entry := range splitTokens(s.text("dohTrusted")) {
			if pr, err := netip.ParsePrefix(entry); err == nil && !strings.Contains(entry, "%") {
				c.DoHTrusted = append(c.DoHTrusted, pr.String())
			} else if a, err := netip.ParseAddr(entry); err == nil && a.Zone() == "" {
				c.DoHTrusted = append(c.DoHTrusted, netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
	}
	if name := s.text("dnsName"); name != "" {
		c.DNSName = name
		if s.bool("ddr") {
			c.DDR = true
			c.DDRDoH443 = f.ddrDoH443(s, p.TLS["doh"])
		}
		c.NameAnswers = f.nameAnswers(s, p.Plain, p.TLS)
	}
	c.ListenerInfo = f.listenerInfo()
	c.NoModule = !(in.dnsbl && in.enabled && in.pfbDNS) // DNSBL runs only while pfBlockerNG and pfB-DNS are on
	c.ReplyLog = c.NoModule && in.replyLogging
	if !p.Standalone {
		c.Unbound = net.JoinHostPort(cmp.Or(f.Resolver.Loopback, "127.0.0.1"), strconv.Itoa(portOr(f.Resolver.BackendPort, 5353)))
	}
	c.Forward = f.forwardConfig(s, p)
	return c, warnings
}

// pfbSettings reads the pfbdns projection's values.
type pfbSettings map[string]any

func (s pfbSettings) text(key string) string { return dnslisten.Settings(s).Text(key) }
func (s pfbSettings) bool(key string) bool   { return dnslisten.Settings(s).Bool(key) }
func (s pfbSettings) int(key string) int64   { v, _ := s[key].(int64); return v }

func (s pfbSettings) vipOnlyFamilies(kind string) []int {
	return dnslisten.Settings(s).VIPOnlyFamilies(kind)
}

var (
	splitTokens  = dnslisten.SplitTokens
	portOr       = dnslisten.PortOr
	usable       = dnslisten.Usable
	listenerPort = dnslisten.ListenerPort
)

func (f *dnsFacts) addresses(label string, tokens []string, vipOnly []int, vipOnlyMode bool) ([]string, []string) {
	return f.Addresses(label, tokens, vipOnly, vipOnlyMode)
}

// ddrDoH443 are the addresses DDR advertises DoH on port 443 for: of those DoH listens on, a Resolver VIP whose id is selected, and
// any other address a selected interface carries; never the package's own VIP, which serves 443 itself.
func (f *dnsFacts) ddrDoH443(s pfbSettings, doh bool) []string {
	selected := splitTokens(s.text("ddrDoH443Interfaces"))
	if len(selected) == 0 || !doh {
		return nil
	}
	vipID := map[string]string{}
	for _, v := range f.ResolverVIPs {
		vipID[v.Address] = v.ID
	}
	auto := f.AutoVIPs()
	carried, _ := f.addresses("", selected, nil, false)
	served, _ := f.addresses("", splitTokens(s.text("dohInterfaces")), s.vipOnlyFamilies("doh"), s.bool("vipOnly"))
	var out []string
	for _, a := range served {
		id, isVIP := vipID[a]
		if !slices.Contains(auto, a) && ((!isVIP && slices.Contains(carried, a)) || (isVIP && slices.Contains(selected, id))) {
			out = append(out, a)
		}
	}
	return out
}

// protection is what pfB-ZTA protects by s (#5744), all but what depends on the client (pfbDNS.protect), and warnings that name what of s is not
// there: an interface without a device cannot be protected. aliases are the platform's. With the mode off they count too: a Group Policy can set another.
func (f *dnsFacts) protection(s pfbSettings, aliases map[string][]netip.Prefix) (p pinhole.Protection, warnings []string) {
	var without []string
	for _, token := range splitTokens(s.text("ztaInterfaces")) {
		if device := f.Interfaces[token].Device; device != "" {
			p.Interfaces = append(p.Interfaces, device)
		} else {
			without = append(without, token)
		}
	}
	if len(without) > 0 {
		warnings = append(warnings, "pfB-ZTA does not protect the clients on "+strings.Join(without, ", ")+": no such interface")
	}
	if len(p.Interfaces) == 0 {
		return p, warnings
	}
	for _, i := range f.Interfaces {
		if i.Device == "" {
			continue
		}
		if i.Internal {
			p.Internal = append(p.Internal, i.Device)
			p.InternalAddresses = append(p.InternalAddresses, i.Addresses...)
		}
		if !i.Bridged && !slices.Contains(p.Interfaces, i.Device) {
			p.Unprotected = append(p.Unprotected, i.Device)
		}
	}
	for _, names := range []*[]string{&p.Interfaces, &p.Internal, &p.InternalAddresses, &p.Unprotected} {
		slices.Sort(*names)
		*names = slices.Compact(*names)
	}
	if alias := s.text("ztaExempt"); alias != "" {
		members, found := aliases[alias]
		if !found {
			warnings = append(warnings, fmt.Sprintf("pfB-ZTA exempts no destination: there is no Host or Network alias %q", alias))
		}
		p.ExemptTo = networks(members)
	}
	return p, warnings
}

// networks are all, each once and in one order, as the firewall takes them.
func networks(all []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(all))
	for _, p := range all {
		if p.IsValid() && !p.Addr().Is4In6() { // pfB-DNS takes an IPv4-mapped one for no client either
			out = append(out, p.Masked())
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return slices.Compact(out)
}

// nameAnswers is what the DNS Name is answered with by the address a query reached (#3694): a Resolver VIP answers with itself
// and the other family's VIP; any other address with the usable addresses of the interface that carries it; in VIP-Only Mode
// every served address answers with the VIP pair. As LOCAL=ADDR[,ADDR] values.
func (f *dnsFacts) nameAnswers(s pfbSettings, plain []string, tlsOn map[string]bool) []string {
	locals := slices.Clone(plain)
	for _, kind := range []string{"dot", "doh", "doq"} {
		if tlsOn[kind] {
			a, _ := f.addresses("", splitTokens(s.text(kind+"Interfaces")), s.vipOnlyFamilies(kind), s.bool("vipOnly"))
			locals = append(locals, a...)
		}
	}
	family := func(a string) int {
		if strings.Contains(a, ":") {
			return 6
		}
		return 4
	}
	vips := map[int]string{}
	for _, v := range f.ResolverVIPs {
		if u, ok := usable(v.Address); ok {
			if _, held := vips[family(u)]; !held {
				vips[family(u)] = u
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(local string, pair []string) {
		if !seen[local] && len(pair) > 0 {
			seen[local] = true
			out = append(out, local+"="+strings.Join(pair, ","))
		}
	}
	if s.bool("vipOnly") {
		var pair []string
		for _, fam := range []int{4, 6} {
			if v, ok := vips[fam]; ok {
				pair = append(pair, v)
			}
		}
		for _, l := range append(locals, dnsLoopback...) {
			add(l, pair)
		}
		return out
	}
	carried := map[string][]string{}
	for _, c := range f.Carriers {
		own := map[int]string{}
		var order []string
		for _, a := range c.Addresses {
			if u, ok := usable(a); ok {
				if _, held := own[family(u)]; !held {
					own[family(u)] = u
					order = append(order, u)
				}
			}
		}
		for _, a := range order {
			if _, held := carried[a]; !held {
				carried[a] = order
			}
		}
	}
	for _, l := range locals {
		u, ok := usable(l)
		if !ok {
			continue
		}
		if vips[family(u)] == u {
			pair := []string{u}
			if other, ok := vips[10-family(u)]; ok {
				pair = append(pair, other)
			}
			add(u, pair)
		} else {
			add(u, carried[u])
		}
	}
	return out
}

// listenerInfo is the label of each address pfB-DNS can serve (the status's Interface column), as ADDR=BASE64(label): loopback is
// Localhost; another address is the description of the interface that carries it, or of the interface a VIP is on; the first wins.
func (f *dnsFacts) listenerInfo() []string {
	labels := map[string]bool{}
	var out []string
	add := func(address, label string) {
		a, err := netip.ParseAddr(address)
		if err != nil || !safeLabel(label) {
			return
		}
		key := a.Unmap().WithZone("").String()
		if !labels[key] {
			labels[key] = true
			out = append(out, key+"="+base64.StdEncoding.EncodeToString([]byte(label)))
		}
	}
	for _, l := range dnsLoopback {
		add(l, "Localhost")
	}
	for _, c := range f.Carriers {
		for _, a := range c.Addresses {
			add(a, c.Description)
		}
	}
	for _, v := range f.VIPs {
		add(v.Address, v.Description)
	}
	return out
}

// safeLabel is a description that may label a listener: valid UTF-8, not empty, and no control, format or line or paragraph separator
// character; another owns no address, so that the next interface that carries it does.
func safeLabel(label string) bool {
	return label != "" && utf8.ValidString(label) && !strings.ContainsFunc(label, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

// upstreamServer is dnslisten's, over forward's transports.
func upstreamServer(t forward.Transport, address, host string) (forward.Server, bool) {
	s, ok := dnslisten.UpstreamServer(string(t), address, host)
	return forwardServer(s), ok
}

func forwardServer(s dnslisten.Server) forward.Server {
	return forward.Server{Transport: forward.Transport(s.Transport), Addr: s.Addr, Host: s.Host, DoHPort: s.DoHPort, RelayURL: s.RelayURL}
}

// forwardConfig is what pfB-DNS forwards to: Standalone, the System > General Setup servers (and the learned ones when they may
// override) or the custom list, each server over its row's transport, the System ones over the System Transport (#4410); Unbound
// mode, Unbound, with the fallback chain System servers, learned servers when allowed, Quad9, Cloudflare, Google, or none and
// no public bootstrap with unboundFallback off (#6528). Every mode routes the domain overrides to their own servers, and caches what it
// forwards itself. A System or learned server that is pfB-DNS itself (loopback, or one of own, the addresses it listens on) is left out,
// with a warning.
func (f *dnsFacts) forwardConfig(s pfbSettings, p *dnslisten.Plan) forward.Config {
	t := forward.Transport(dnslisten.Settings(s).SystemTransport())
	servers, public := p.System, publicFallback
	system := func() []forward.Server {
		var out []forward.Server
		for _, srv := range servers {
			sv, ok := srv.Upstream(string(t))
			if server := forwardServer(sv); ok && !slices.Contains(out, server) {
				out = append(out, server)
			}
		}
		return out
	}
	c := forward.Config{
		CacheMax: time.Duration(s.int("cacheMaxTime")) * time.Second, CacheSize: int(s.int("cacheSize")),
		SecondServerDelay: time.Duration(s.int("secondServerDelayMs")) * time.Millisecond,
	}
	if f.System.DomainLocal {
		c.LocalDomain = strings.ToLower(strings.TrimSuffix(f.System.Domain, "."))
	}
	if p.Standalone {
		if p.Custom {
			for _, line := range strings.Split(s.text("customServers"), "\n") { // a row: its transport, then its server
				if sv, ok := dnslisten.CustomRow(line); ok {
					c.Servers = append(c.Servers, forwardServer(sv))
				}
			}
		} else {
			c.Servers = system()
		}
	} else {
		c.Unbound = true
		if s.bool("unboundFallback") {
			c.Fallback = system()
		} else {
			public = nil
		}
		if t != forward.ODoH { // public addresses only bootstrap ODoH's two configured names
			for _, pf := range public {
				for _, a := range pf.addrs {
					host := pf.host
					if t == forward.UDP {
						host = ""
					}
					sv, _ := upstreamServer(t, a, host)
					c.Fallback = append(c.Fallback, sv)
				}
			}
		}
	}
	for _, d := range f.DomainOverrides {
		address, port, _ := strings.Cut(d.Address, "@")
		if p, ok := listenerPort(port); ok {
			address = net.JoinHostPort(address, strconv.Itoa(p))
		}
		ot := forward.UDP
		if d.TLS {
			ot = forward.DoT
		}
		domain := strings.ToLower(strings.TrimSuffix(d.Domain, "."))
		sv, ok := upstreamServer(ot, address, d.Host)
		if !ok || domain == "" {
			continue
		}
		if i := slices.IndexFunc(c.Domains, func(r forward.DomainRoute) bool { return r.Domain == domain }); i >= 0 {
			c.Domains[i].Servers = append(c.Domains[i].Servers, sv)
		} else {
			c.Domains = append(c.Domains, forward.DomainRoute{Domain: domain, Servers: []forward.Server{sv}})
		}
	}
	for _, srv := range servers {
		if a, err := netip.ParseAddr(srv.Address); err == nil {
			c.Bootstrap = append(c.Bootstrap, netip.AddrPortFrom(a.Unmap(), 53))
		}
	}
	for _, p := range public {
		a := netip.MustParseAddr(p.addrs[0])
		c.Bootstrap = append(c.Bootstrap, netip.AddrPortFrom(a, 53))
	}
	return c
}

// localRecords are the names pfB-DNS answers itself (#4298 section 2), in the order that decides a PTR: host overrides (and their
// aliases), static DHCP mappings, the router's own name (on the addresses plain DNS listens on), the DHCP leases.
func (f *dnsFacts) localRecords(plain []string, leases []platform.Lease) []local.Record {
	trim := func(name string) string { return strings.TrimRight(strings.TrimSpace(name), ".") } // the table drops a name with a space
	join := func(host, domain string) string {
		host, domain = trim(host), trim(domain)
		switch {
		case host == "":
			return domain
		case domain == "" || strings.Contains(host, "."):
			return host
		}
		return host + "." + domain
	}
	parse := func(list []string) []netip.Addr {
		var out []netip.Addr
		for _, a := range list {
			if ad, err := netip.ParseAddr(a); err == nil {
				out = append(out, ad)
			}
		}
		return out
	}
	var out []local.Record
	for _, h := range f.HostOverrides {
		addrs := parse(h.Addresses)
		out = append(out, local.Record{Name: join(h.Host, h.Domain), Addrs: addrs})
		for _, a := range h.Aliases {
			out = append(out, local.Record{Name: join(a.Host, a.Domain), Addrs: addrs})
		}
	}
	for _, m := range f.StaticMaps {
		if m.Hostname != "" {
			out = append(out, local.Record{Name: join(m.Hostname, cmp.Or(m.Domain, f.System.Domain)), Addrs: parse([]string{m.Address})})
		}
	}
	if f.System.Hostname != "" {
		out = append(out, local.Record{Name: join(f.System.Hostname, f.System.Domain), Addrs: parse(plain)})
	}
	// A DHCP client names a host under the system's domain only, and never one the records above hold
	held := map[string]bool{}
	for _, r := range out {
		held[local.ASCIILower(r.Name)] = true
	}
	domain := "." + local.ASCIILower(trim(f.System.Domain))
	for _, l := range leases {
		name := trim(l.Hostname)
		if name == "" {
			continue
		}
		if !strings.Contains(name, ".") {
			name = join(name, f.System.Domain)
		} else if domain == "." || !strings.HasSuffix(local.ASCIILower(name), domain) {
			continue
		}
		if a, err := netip.ParseAddr(l.Address); err == nil && !held[local.ASCIILower(name)] {
			out = append(out, local.Record{Name: name, Addrs: []netip.Addr{a}})
		}
	}
	return out
}

// serversToCheck are the servers DNS > Status checks (#4410), and the bootstrap that resolves them: by the plan the forwarder
// follows, Standalone's servers, or in Unbound mode the fallback chain's System servers (not the built-in public resolvers). A System
// server at one of the addresses pfB-DNS itself listens on is left out, as the forwarder leaves it out. With nothing served, no
// server is checked, and the bootstrap is the one the stored settings name, for a row DNS General checks.
func (f *dnsFacts) serversToCheck(in dnsInputs) ([]forward.Server, []netip.AddrPort) {
	s := pfbSettings(in.pfbdns)
	p, _ := dnslisten.PlanOf(in.listen(), &f.Facts)
	if p == nil {
		p = &dnslisten.Plan{Standalone: s.text("mode") == "standalone"}
		p.System, _ = f.SystemServers(dnslisten.Settings(s), nil, nil)
		return nil, f.forwardConfig(s, p).Bootstrap
	}
	c := f.forwardConfig(s, p)
	servers := c.Servers
	if len(c.Fallback) > 0 {
		public := 0
		if dnslisten.Settings(s).SystemTransport() != string(forward.ODoH) {
			for _, pf := range publicFallback {
				public += len(pf.addrs)
			}
		}
		servers = c.Fallback[:len(c.Fallback)-public]
	}
	return servers, c.Bootstrap
}
