package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
)

// dnsFacts is the platform's data pfB-DNS is configured from (#4303, #4298), raw as the platform holds it: the DNS platform
// driver's (settings.AdapterDNS on pfSense; dns_platform.json in the state directory on the file platform). Core owns every
// rule that turns it into what pfB-DNS serves (dnsConfigOf).
type dnsFacts struct {
	// Interfaces is every token an interface list can name ("all", "lo0", an interface, a VIP id, an address): its state (up,
	// down; a token the platform does not know is absent) and its addresses
	Interfaces map[string]struct {
		State     string   `json:"state"`
		Addresses []string `json:"addresses"`
	} `json:"interfaces"`
	// Carriers are the configured interfaces in the platform's order: each one's description and own addresses
	Carriers []struct {
		Description string   `json:"description"`
		Addresses   []string `json:"addresses"`
	} `json:"carriers"`
	// VIPs are the virtual addresses, each with the description of the interface it is on
	VIPs []struct {
		Address     string `json:"address"`
		Description string `json:"description"`
	} `json:"vips"`
	// ResolverVIPs are the active Resolver VIPs (#3694); Auto is one the package created, served on the standard ports
	ResolverVIPs []struct {
		Address string `json:"address"`
		ID      string `json:"id"`
		Auto    bool   `json:"auto"`
	} `json:"resolverVips"`
	Resolver struct {
		Moved       bool   `json:"moved"`       // the Resolver is moved off its port for pfB-DNS (Unbound mode)
		Restoring   bool   `json:"restoring"`   // a restore is putting the moved Resolver back: pfB-DNS must stop first
		Port        string `json:"port"`        // the Resolver's Listen Port, which pfB-DNS serves plain DNS on
		BackendPort string `json:"backendPort"` // Unbound's PROXYv2 port, where pfB-DNS forwards in Unbound mode
		Loopback    string `json:"loopback"`    // the loopback address Unbound's backend listens on
	} `json:"resolver"`
	System struct {
		Hostname string `json:"hostname"`
		Domain   string `json:"domain"`
		Servers  []struct {
			Address string `json:"address"`
			Host    string `json:"host"`
		} `json:"servers"` // System > General Setup
		DynamicServers []string `json:"dynamicServers"` // learned from DHCP, PPP or a remote OpenVPN server
		AllowOverride  bool     `json:"allowOverride"`  // "Allow DNS server list to be overridden by DHCP/PPP on WAN or remote OpenVPN server"
	} `json:"system"`
	HostOverrides []struct {
		Host      string   `json:"host"`
		Domain    string   `json:"domain"`
		Addresses []string `json:"addresses"`
		Aliases   []struct {
			Host   string `json:"host"`
			Domain string `json:"domain"`
		} `json:"aliases"`
	} `json:"hostOverrides"`
	StaticMaps []struct {
		Hostname string `json:"hostname"`
		Domain   string `json:"domain"`
		Address  string `json:"address"`
	} `json:"staticMaps"`
	DomainOverrides []struct {
		Domain  string `json:"domain"`
		Address string `json:"address"` // ADDR, or ADDR@PORT
		TLS     bool   `json:"tls"`
		Host    string `json:"host"`
	} `json:"domainOverrides"`
	Kea local.Kea `json:"kea"`
}

var dnsLoopback = []string{"127.0.0.1", "::1"}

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

// dnsConfigOf is what pfB-DNS serves for in and f, nil when it is off, and the warnings about what it leaves out.
func dnsConfigOf(in dnsInputs, f *dnsFacts) (*dns.Config, []string) {
	s := pfbSettings(in.pfbdns)
	// Standalone serves while pfBlockerNG and pfB-DNS are on; otherwise a Resolver moved off its port is served (Unbound mode), whatever
	// the switches say, until a restore puts it back (restoring): the moved Resolver answers no client itself
	standalone := s.text("mode") == "standalone" && in.enabled && in.pfbDNS
	if !standalone && (!f.Resolver.Moved || f.Resolver.Restoring) {
		return nil, nil
	}
	var warnings []string
	c := &dns.Config{Port: portOr(f.Resolver.Port, 53)}

	tokens := splitTokens(s.text("interfaces"))
	plain, skipped := f.addresses(tokens, s.vipOnlyFamilies("plain"), s.bool("vipOnly"))
	warnings = append(warnings, skippedWarnings("plain DNS", skipped)...)
	if len(tokens) == 0 {
		warnings = append(warnings, "the plain DNS interface list names no interface; plain DNS is served on loopback only")
	}
	auto := f.autoVIPs()
	c.Listen, c.Listen53 = splitManaged(append(plain, dnsLoopback...), auto)

	name := s.text("dnsName")
	tlsOn := map[string]bool{}
	type transport struct {
		key, label  string
		listen, std *[]string
		port, port6 *int
	}
	for _, t := range []transport{{"dot", "DoT", &c.DoTListen, &c.DoTListen853, &c.DoTPort, &c.DoTPort6},
		{"doh", "DoH", &c.DoHListen, &c.DoHListen443, &c.DoHPort, &c.DoHPort6},
		{"doq", "DoQ", &c.DoQListen, &c.DoQListen853, &c.DoQPort, &c.DoQPort6}} {
		if !s.bool(t.key) {
			continue
		}
		port, ok := listenerPort(s.text(t.key + "Port"))
		list := splitTokens(s.text(t.key + "Interfaces"))
		switch {
		case name == "":
			warnings = append(warnings, t.label+" requires a valid DNS Name; "+t.label+" is not served")
			continue
		case !ok:
			warnings = append(warnings, "the stored "+t.label+" port is not a whole number from 1 to 65535; "+t.label+" is not served")
			continue
		case len(list) == 0:
			warnings = append(warnings, "the stored "+t.label+" interface list names no interface; "+t.label+" is not served")
			continue
		}
		addrs, skipped := f.addresses(list, s.vipOnlyFamilies(t.key), s.bool("vipOnly"))
		warnings = append(warnings, skippedWarnings(t.label, skipped)...)
		*t.listen, *t.std = splitManaged(append(addrs, dnsLoopback...), auto)
		*t.port = port
		if p6, ok := listenerPort(s.text(t.key + "Port6")); ok {
			*t.port6 = p6
		}
		tlsOn[t.key] = true
	}
	if tlsOn["doh"] {
		for _, entry := range splitTokens(s.text("dohTrusted")) {
			if p, err := netip.ParsePrefix(entry); err == nil && !strings.Contains(entry, "%") {
				c.DoHTrusted = append(c.DoHTrusted, p.String())
			} else if a, err := netip.ParseAddr(entry); err == nil && a.Zone() == "" {
				c.DoHTrusted = append(c.DoHTrusted, netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
	}

	if name != "" {
		c.DNSName = name
		if s.bool("ddr") {
			c.DDR = true
			c.DDRDoH443 = f.ddrDoH443(s, tlsOn["doh"])
		}
		c.NameAnswers = f.nameAnswers(s, plain, tlsOn)
	}
	c.ListenerInfo = f.listenerInfo()
	c.NoModule = !(in.dnsbl && in.enabled && in.pfbDNS) // DNSBL runs only while pfBlockerNG and pfB-DNS are on
	c.ReplyLog = c.NoModule && in.replyLogging
	own := slices.Concat(c.Listen, c.Listen53, c.DoTListen, c.DoTListen853, c.DoHListen, c.DoHListen443, c.DoQListen, c.DoQListen853)
	fwd, loops := f.forwardConfig(s, standalone, own)
	warnings = append(warnings, loops...)
	if standalone && len(fwd.Servers) == 0 {
		// Standalone with nothing to forward to would answer every other name SERVFAIL: Unbound keeps answering
		warnings = append(warnings, "Standalone mode has no usable DNS server to forward to; pfB-DNS does not take over from the DNS Resolver")
		if !f.Resolver.Moved || f.Resolver.Restoring {
			return nil, warnings
		}
		standalone = false
		fwd, _ = f.forwardConfig(s, false, own)
	}
	if !standalone {
		c.Unbound = hostPort(cmpOr(f.Resolver.Loopback, "127.0.0.1"), strconv.Itoa(portOr(f.Resolver.BackendPort, 5353)))
	}
	c.Forward = fwd
	return c, warnings
}

// pfbSettings reads the pfbdns projection's values.
type pfbSettings map[string]any

func (s pfbSettings) text(key string) string { v, _ := s[key].(string); return strings.TrimSpace(v) }
func (s pfbSettings) bool(key string) bool   { v, _ := s[key].(bool); return v }
func (s pfbSettings) int(key string) int64   { v, _ := s[key].(int64); return v }

// vipOnlyFamilies are the IP families whose Resolver VIP stands in for kind's interface addresses (#3694): every family in
// VIP-only mode; else only DoH's families whose port is 443, where 443 belongs to the webConfigurator or a reverse proxy.
func (s pfbSettings) vipOnlyFamilies(kind string) []int {
	if s.bool("vipOnly") {
		return []int{4, 6}
	}
	if kind != "doh" {
		return nil
	}
	var families []int
	for _, f := range []struct {
		family int
		key    string
	}{{4, "dohPort"}, {6, "dohPort6"}} {
		port := s.text(f.key)
		if port == "" {
			port = s.text("dohPort")
		}
		if p, ok := listenerPort(port); ok && p == 443 {
			families = append(families, f.family)
		}
	}
	return families
}

// splitTokens is a stored list's distinct words, split at spaces and commas, in order.
func splitTokens(list string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// listenerPort is a stored port: 1-65535 in at most 5 decimal digits.
func listenerPort(v string) (int, bool) {
	if v == "" || len(v) > 5 || strings.Trim(v, "0123456789") != "" {
		return 0, false
	}
	p, _ := strconv.Atoi(v)
	return p, p >= 1 && p <= 65535
}

func portOr(v string, def int) int {
	if p, ok := listenerPort(v); ok {
		return p
	}
	return def
}

func cmpOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// usable is an address a client can be given: valid, no zone, not link-local, not loopback; in its canonical spelling.
func usable(address string) (string, bool) {
	a, err := netip.ParseAddr(address)
	if err != nil || a.Zone() != "" || a.IsLinkLocalUnicast() || a.IsLoopback() {
		return "", false
	}
	return a.Unmap().String(), true
}

type skip struct{ token, why string }

// addresses are the addresses a listener binds for an interface list, as pfSense's unbound.inc binds them: each interface that is up
// (its addresses), every address of the box for "all" (a wildcard cannot answer from the address queried), nothing for an empty
// list. The Resolver VIPs join them, or in vipOnly families take that family's place; VIP-only mode serves the VIPs alone. A list
// that names no usable address gets no VIP unless it is loopback only.
func (f *dnsFacts) addresses(tokens []string, vipOnly []int, vipOnlyMode bool) ([]string, []skip) {
	if vipOnlyMode {
		var out []string
		for _, v := range f.ResolverVIPs {
			out = append(out, v.Address)
		}
		return out, nil
	}
	var listen []string
	var skipped []skip
	walk := tokens
	if slices.Contains(tokens, "all") {
		walk = []string{"all"}
	}
	for _, token := range walk {
		info, known := f.Interfaces[token]
		if _, err := netip.ParseAddr(token); err == nil && !known { // an address entry is itself
			info.Addresses, known = []string{token}, true
		}
		if known && info.State == "down" {
			skipped = append(skipped, skip{token, "down"})
			continue
		}
		found := false
		for _, a := range info.Addresses {
			if u, ok := usable(a); ok {
				found = true
				if !slices.Contains(listen, u) {
					listen = append(listen, u)
				}
			}
		}
		if !found && token != "all" && token != "lo0" {
			why := "unknown"
			if known {
				why = "no address"
			}
			skipped = append(skipped, skip{token, why})
		}
	}
	loopbackOnly := len(tokens) > 0 && !slices.ContainsFunc(tokens, func(t string) bool { return t != "lo0" })
	if len(listen) == 0 && !loopbackOnly {
		return nil, skipped
	}
	for _, v := range f.ResolverVIPs {
		family := 4
		if strings.Contains(v.Address, ":") {
			family = 6
		}
		replaced := false
		if slices.Contains(vipOnly, family) {
			for i, a := range listen {
				if strings.Contains(a, ":") == (family == 6) {
					listen[i], replaced = v.Address, true
				}
			}
		}
		if !replaced {
			listen = append(listen, v.Address)
		}
	}
	return slices.Compact(listen), skipped
}

func skippedWarnings(label string, skipped []skip) []string {
	var out []string
	for _, s := range skipped {
		switch s.why {
		case "unknown":
			out = append(out, fmt.Sprintf("%s interface %q is not a configured interface; it is skipped", label, s.token))
		case "down":
			out = append(out, fmt.Sprintf("%s interface %s is down or disabled; it adds no listener", label, s.token))
		default:
			out = append(out, fmt.Sprintf("%s interface %s has no usable address; it adds no listener", label, s.token))
		}
	}
	return out
}

// autoVIPs are the active Resolver VIPs the package created: served on the standard ports.
func (f *dnsFacts) autoVIPs() []string {
	var out []string
	for _, v := range f.ResolverVIPs {
		if v.Auto {
			out = append(out, v.Address)
		}
	}
	return out
}

// splitManaged parts addresses into those served on the configured port and the package's VIPs, served on the standard one.
func splitManaged(addresses, auto []string) (configured, standard []string) {
	for _, a := range addresses {
		if slices.Contains(auto, a) {
			if !slices.Contains(standard, a) {
				standard = append(standard, a)
			}
		} else if !slices.Contains(configured, a) {
			configured = append(configured, a)
		}
	}
	return configured, standard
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
	auto := f.autoVIPs()
	carried, _ := f.addresses(selected, nil, false)
	served, _ := f.addresses(splitTokens(s.text("dohInterfaces")), s.vipOnlyFamilies("doh"), s.bool("vipOnly"))
	var out []string
	for _, a := range served {
		id, isVIP := vipID[a]
		if !slices.Contains(auto, a) && ((!isVIP && slices.Contains(carried, a)) || (isVIP && slices.Contains(selected, id))) {
			out = append(out, a)
		}
	}
	return out
}

// nameAnswers is what the DNS Name is answered with by the address a query reached (#3694): a Resolver VIP answers with itself
// and the other family's VIP; any other address with the usable addresses of the interface that carries it; in VIP-only mode
// every served address answers with the VIP pair. As LOCAL=ADDR[,ADDR] values.
func (f *dnsFacts) nameAnswers(s pfbSettings, plain []string, tlsOn map[string]bool) []string {
	locals := slices.Clone(plain)
	for _, kind := range []string{"dot", "doh", "doq"} {
		if tlsOn[kind] {
			a, _ := f.addresses(splitTokens(s.text(kind+"Interfaces")), s.vipOnlyFamilies(kind), s.bool("vipOnly"))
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

func hostPort(host, port string) string { return net.JoinHostPort(host, port) }

// transportOf is the forwarder's transport for the Transport setting.
func transportOf(setting string) forward.Transport {
	switch setting {
	case "dot":
		return forward.DoT
	case "doh":
		return forward.DoH
	case "doq":
		return forward.DoQ
	}
	return forward.UDP
}

// upstreamServer is one configured upstream over t: an address (a port of 0 is the transport's), a TLS host name, or both.
func upstreamServer(t forward.Transport, address, host string) (forward.Server, bool) {
	s := forward.Server{Transport: t, Host: strings.TrimSuffix(host, ".")}
	if address != "" {
		if ap, err := netip.ParseAddrPort(address); err == nil {
			s.Addr = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		} else if a, err := netip.ParseAddr(address); err == nil && a.Zone() == "" {
			s.Addr = netip.AddrPortFrom(a.Unmap(), 0)
		} else {
			return s, false
		}
	}
	return s, s.Addr.Addr().IsValid() || s.Host != ""
}

// customServer is one line of the custom server list: ADDR, ADDR HOST, HOST, or (DoH) an https:// URL with its path.
func customServer(t forward.Transport, line string) (forward.Server, bool) {
	words := strings.Fields(line)
	switch {
	case len(words) == 1 && strings.HasPrefix(words[0], "https://") && t == forward.DoH:
		u, err := url.Parse(words[0])
		if err != nil || u.Hostname() == "" {
			return forward.Server{}, false
		}
		s := forward.Server{Transport: t, Path: u.EscapedPath()}
		port, _ := strconv.Atoi(u.Port())
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			s.Addr = netip.AddrPortFrom(a.Unmap(), uint16(port))
		} else {
			s.Host = u.Hostname()
			if port != 0 {
				s.Addr = netip.AddrPortFrom(netip.Addr{}, uint16(port))
			}
		}
		return s, true
	case len(words) == 1:
		if _, err := netip.ParseAddr(words[0]); err == nil {
			return upstreamServer(t, words[0], "")
		}
		if _, err := netip.ParseAddrPort(words[0]); err == nil {
			return upstreamServer(t, words[0], "")
		}
		return upstreamServer(t, "", words[0])
	case len(words) == 2:
		return upstreamServer(t, words[0], words[1])
	}
	return forward.Server{}, false
}

// forwardConfig is what pfB-DNS forwards to: Standalone, the System > General Setup servers (and the learned ones when they may
// override) or the custom list, over the Transport; Unbound mode, Unbound, with the fallback chain System servers, learned
// servers when allowed, Quad9, Cloudflare, Google (DoQ asks the public ones over DoT, which they all serve). Every mode routes
// the domain overrides to their own servers, and caches what it forwards itself. A System or learned server that is pfB-DNS itself
// (loopback, or one of own, the addresses it listens on) is left out, with a warning.
func (f *dnsFacts) forwardConfig(s pfbSettings, standalone bool, own []string) (forward.Config, []string) {
	t := transportOf(s.text("transport"))
	type sysServer struct{ address, host string }
	var servers []sysServer
	for _, srv := range f.System.Servers {
		servers = append(servers, sysServer{srv.Address, srv.Host})
	}
	if f.System.AllowOverride {
		for _, a := range f.System.DynamicServers {
			servers = append(servers, sysServer{a, ""})
		}
	}
	var warnings []string
	servers = slices.DeleteFunc(servers, func(srv sysServer) bool {
		a, err := netip.ParseAddr(srv.address)
		if err != nil || !(a.IsLoopback() || slices.Contains(own, a.Unmap().String())) {
			return false
		}
		warnings = append(warnings, fmt.Sprintf("the DNS server %s is pfB-DNS itself; it is not forwarded to", srv.address))
		return true
	})
	system := func() []forward.Server {
		var out []forward.Server
		for _, srv := range servers {
			if sv, ok := upstreamServer(t, srv.address, srv.host); ok && !slices.Contains(out, sv) {
				out = append(out, sv)
			}
		}
		return out
	}
	c := forward.Config{CacheMax: time.Duration(s.int("cacheMaxTime")) * time.Second, CacheSize: int(s.int("cacheSize"))}
	if standalone {
		if s.text("servers") == "custom" {
			for _, line := range strings.Split(s.text("customServers"), "\n") {
				if sv, ok := customServer(t, line); ok {
					c.Servers = append(c.Servers, sv)
				}
			}
		} else {
			c.Servers = system()
		}
	} else {
		c.Unbound = true
		c.Fallback = system()
		public := t
		if public == forward.DoQ {
			public = forward.DoT
		}
		for _, p := range publicFallback {
			for _, a := range p.addrs {
				host := p.host
				if public == forward.UDP {
					host = ""
				}
				sv, _ := upstreamServer(public, a, host)
				c.Fallback = append(c.Fallback, sv)
			}
		}
	}
	for _, d := range f.DomainOverrides {
		address, port, _ := strings.Cut(d.Address, "@")
		if p, ok := listenerPort(port); ok {
			address = hostPort(address, strconv.Itoa(p))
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
		if a, err := netip.ParseAddr(srv.address); err == nil {
			c.Bootstrap = append(c.Bootstrap, netip.AddrPortFrom(a.Unmap(), 53))
		}
	}
	for _, p := range publicFallback {
		a := netip.MustParseAddr(p.addrs[0])
		c.Bootstrap = append(c.Bootstrap, netip.AddrPortFrom(a, 53))
	}
	return c, warnings
}

// localRecords are the names pfB-DNS answers itself (#4298 section 2), in the order that decides a PTR: host overrides (and their
// aliases), static DHCP mappings, the router's own name (on the addresses plain DNS listens on), Kea's leases.
func (f *dnsFacts) localRecords(plain []string, leases []local.Lease) []local.Record {
	join := func(host, domain string) string {
		host, domain = strings.TrimSuffix(host, "."), strings.TrimSuffix(domain, ".")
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
			out = append(out, local.Record{Name: join(m.Hostname, cmpOr(m.Domain, f.System.Domain)), Addrs: parse([]string{m.Address})})
		}
	}
	if f.System.Hostname != "" {
		out = append(out, local.Record{Name: join(f.System.Hostname, f.System.Domain), Addrs: parse(plain)})
	}
	// A DHCP client names a host under the system's domain only, and never one the records above hold
	held := map[string]bool{}
	for _, r := range out {
		held[strings.ToLower(strings.TrimSuffix(r.Name, "."))] = true
	}
	domain := "." + strings.ToLower(strings.TrimSuffix(f.System.Domain, "."))
	for _, l := range leases {
		name := strings.TrimSuffix(l.Hostname, ".")
		if !strings.Contains(name, ".") {
			name = join(name, f.System.Domain)
		} else if domain == "." || !strings.HasSuffix(strings.ToLower(name), domain) {
			continue
		}
		if !held[strings.ToLower(name)] {
			out = append(out, local.Record{Name: name, Addrs: []netip.Addr{l.Addr}})
		}
	}
	return out
}
