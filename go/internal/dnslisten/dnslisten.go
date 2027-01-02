// Package dnslisten is which sockets pfB-DNS listens on (#4303): a pure function of the pfbdns settings, the package's switches and
// the platform's data. The Outpost binds what it says, as root, or Core itself on a platform without one (#4740); Core derives
// what it serves around those sockets (names, DDR, the forwarder) from the same function.
package dnslisten

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Facts is the platform's data pfB-DNS is configured from (#4303, #4298): the settings adapter's dns op on pfSense, which the
// Outpost regroups into the platform document's sections (go/internal/platform) for Core.
type Facts struct {
	// Interfaces is every token an interface list can name ("all", "lo0", an interface, a VIP id, an address): its state (up,
	// down; a token the platform does not know is absent) and its addresses
	Interfaces map[string]Interface `json:"interfaces"`
	// Carriers are the configured interfaces in the platform's order: each one's description and own addresses
	Carriers []Carrier `json:"carriers"`
	// VIPs are the virtual addresses, each with the description of the interface it is on
	VIPs []VIP `json:"vips"`
	// ResolverVIPs are the active Resolver VIPs (#3694); Auto is one the package created, served on the standard ports
	ResolverVIPs    []ResolverVIP    `json:"resolverVips"`
	Resolver        Resolver         `json:"resolver"`
	System          System           `json:"system"`
	HostOverrides   []HostOverride   `json:"hostOverrides"`
	StaticMaps      []StaticMap      `json:"staticMaps"`
	DomainOverrides []DomainOverride `json:"domainOverrides"`
}

// Interface is one interface token's state and addresses.
type Interface struct {
	State     string   `json:"state"`
	Addresses []string `json:"addresses"`
	Device    string   `json:"device,omitempty"` // the name the firewall's rules know it by; "": it has none
	// Internal: the interface has no gateway, so its networks are the administrator's own. Bridged: it is a bridge or a member of one, where
	// a neighbour's interface does not tell which of them its packets come in on. (#5744)
	Internal bool `json:"internal,omitempty"`
	Bridged  bool `json:"bridged,omitempty"`
}

// Carrier is one configured interface: its description and own addresses.
type Carrier struct {
	Description string   `json:"description"`
	Addresses   []string `json:"addresses"`
}

// VIP is one virtual address, with the description of the interface it is on.
type VIP struct {
	Address     string `json:"address"`
	Description string `json:"description"`
}

// ResolverVIP is one active Resolver VIP.
type ResolverVIP struct {
	Address string `json:"address"`
	ID      string `json:"id"`
	Auto    bool   `json:"auto"`
}

// Resolver is the platform's own DNS resolver, which Unbound mode forwards to.
type Resolver struct {
	Enabled     bool   `json:"enabled"`     // the DNS Resolver is enabled: Unbound mode forwards to it
	Port        string `json:"port"`        // the Resolver's Listen Port, which pfB-DNS serves plain DNS on
	BackendPort string `json:"backendPort"` // Unbound's PROXYv2 port, where pfB-DNS forwards in Unbound mode
	Loopback    string `json:"loopback"`    // the loopback address Unbound's backend listens on
}

// System is the system's name and DNS servers.
type System struct {
	Hostname       string      `json:"hostname"`
	Domain         string      `json:"domain"`
	DomainLocal    bool        `json:"domainLocal,omitempty"` // no server outside knows Domain: pfB-DNS answers its unknown names itself (#4357)
	Servers        []DNSServer `json:"servers"`               // System > General Setup
	DynamicServers []string    `json:"dynamicServers"`        // learned from DHCP, PPP or a remote OpenVPN server
	AllowOverride  bool        `json:"allowOverride"`         // "Allow DNS server list to be overridden by DHCP/PPP on WAN or remote OpenVPN server"
}

// DNSServer is one System DNS server: its address, TLS hostname, and a relay when the platform selects ODoH.
type DNSServer struct {
	Address  string `json:"address"`
	Host     string `json:"host"`
	RelayURL string `json:"relay,omitempty"`
}

// HostOverride is one host override and its aliases.
type HostOverride struct {
	Host      string   `json:"host"`
	Domain    string   `json:"domain"`
	Addresses []string `json:"addresses"`
	Aliases   []Alias  `json:"aliases"`
}

// Alias is one more name of a host override.
type Alias struct {
	Host   string `json:"host"`
	Domain string `json:"domain"`
}

// StaticMap is one static DHCP mapping.
type StaticMap struct {
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
	Address  string `json:"address"`
}

// DomainOverride is one domain override: where a domain's queries go.
type DomainOverride struct {
	Domain  string `json:"domain"`
	Address string `json:"address"` // ADDR, or ADDR@PORT
	TLS     bool   `json:"tls"`
	Host    string `json:"host"`
}

// Loopback is where every pfB-DNS listener also listens.
var Loopback = []string{"127.0.0.1", "::1"}

// Settings are the pfbdns projection's values.
type Settings map[string]any

func (s Settings) Text(key string) string { v, _ := s[key].(string); return strings.TrimSpace(v) }
func (s Settings) Bool(key string) bool   { v, _ := s[key].(bool); return v }

// Inputs are what Plan reads: the pfbdns projection, pfB-DNS's switch (dns.pfbDnsEnabled) and pfBlockerNG's (maintenance.enabled).
type Inputs struct {
	PfbDNS  Settings
	On      bool
	Enabled bool
}

// Plan is what pfB-DNS listens on: plain DNS on Port (Listen) and on 53 (Listen53, the package's VIPs); each TLS transport on its
// configured ports (IPv6 on its own when set, 0 inherits) and on its standard one for the package's VIPs. Standalone forwards itself
// with Unbound stopped; System are the System > General Setup servers (and the learned ones when they may override) that are not
// pfB-DNS itself, which Standalone forwards to unless Custom, the custom list, is configured.
type Plan struct {
	Port                         int
	Listen, Listen53             []string
	DoTListen, DoTListen853      []string
	DoHListen, DoHListen443      []string
	DoQListen, DoQListen853      []string
	DoTPort, DoHPort, DoQPort    int
	DoTPort6, DoHPort6, DoQPort6 int
	Plain                        []string        // the plain DNS addresses of the interface list, before loopback joined them
	TLS                          map[string]bool // dot, doh, doq: served
	Standalone                   bool
	System                       []SystemServer
	Custom                       bool // Standalone forwards to the custom list, not System
}

// SystemServer is one System or learned DNS server: an address, and the TLS host name pfSense holds for it.
type SystemServer = DNSServer

// Own is every address p listens on.
func (p *Plan) Own() []string {
	return slices.Concat(p.Listen, p.Listen53, p.DoTListen, p.DoTListen853, p.DoHListen, p.DoHListen443, p.DoQListen, p.DoQListen853)
}

// PlanOf is what pfB-DNS listens on for in and f, nil when it is off, and the warnings about what it leaves out.
func PlanOf(in Inputs, f *Facts) (*Plan, []string) {
	s := in.PfbDNS
	// pfB-DNS serves while pfBlockerNG and pfB-DNS are on; Unbound mode also needs the DNS Resolver it forwards to, which the Outpost
	// moves to loopback at runtime when the gateway takes over (config.xml keeps it on its port)
	if !in.Enabled || !in.On {
		return nil, nil
	}
	standalone := s.Text("mode") == "standalone"
	if !standalone && !f.Resolver.Enabled {
		return nil, nil
	}
	var warnings []string
	p := &Plan{Port: PortOr(f.Resolver.Port, 53), TLS: map[string]bool{}}

	tokens := SplitTokens(s.Text("interfaces"))
	plain, skipped := f.Addresses("plain DNS", tokens, s.VIPOnlyFamilies("plain"), s.Bool("vipOnly"))
	warnings = append(warnings, skipped...)
	if len(tokens) == 0 {
		warnings = append(warnings, "the plain DNS interface list names no interface; plain DNS is served on loopback only")
	}
	p.Plain = plain
	auto := f.AutoVIPs()
	p.Listen, p.Listen53 = SplitManaged(append(slices.Clone(plain), Loopback...), auto)

	name := s.Text("dnsName")
	type transport struct {
		key, label  string
		listen, std *[]string
		port, port6 *int
	}
	for _, t := range []transport{{"dot", "DoT", &p.DoTListen, &p.DoTListen853, &p.DoTPort, &p.DoTPort6},
		{"doh", "DoH", &p.DoHListen, &p.DoHListen443, &p.DoHPort, &p.DoHPort6},
		{"doq", "DoQ", &p.DoQListen, &p.DoQListen853, &p.DoQPort, &p.DoQPort6}} {
		if !s.Bool(t.key) {
			continue
		}
		port, ok := ListenerPort(s.Text(t.key + "Port"))
		list := SplitTokens(s.Text(t.key + "Interfaces"))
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
		addrs, skipped := f.Addresses(t.label, list, s.VIPOnlyFamilies(t.key), s.Bool("vipOnly"))
		warnings = append(warnings, skipped...)
		*t.listen, *t.std = SplitManaged(append(addrs, Loopback...), auto)
		*t.port = port
		if p6, ok := ListenerPort(s.Text(t.key + "Port6")); ok {
			*t.port6 = p6
		}
		p.TLS[t.key] = true
	}

	p.System, warnings = f.SystemServers(s, p.Own(), warnings)
	p.Custom = s.Text("servers") == "custom"
	if standalone && !p.forwards(s) {
		// Standalone with nothing to forward to would answer every other name SERVFAIL (#4672): Unbound resolves until a server appears
		if !f.Resolver.Enabled {
			return nil, append(warnings, "Standalone mode has no usable DNS server to forward to, and the DNS Resolver is disabled; pfB-DNS does not serve")
		}
		warnings = append(warnings, "Standalone mode has no usable DNS server to forward to; pfB-DNS forwards to the DNS Resolver until it has one")
		standalone = false
	}
	p.Standalone = standalone
	return p, warnings
}

// forwards is whether Standalone has a server to forward to: one of the custom list, or a usable System one.
func (p *Plan) forwards(s Settings) bool {
	if p.Custom {
		return slices.ContainsFunc(strings.Split(s.Text("customServers"), "\n"), func(line string) bool {
			_, ok := CustomRow(line)
			return ok
		})
	}
	return slices.ContainsFunc(p.System, func(srv SystemServer) bool {
		_, ok := srv.Upstream(s.SystemTransport())
		return ok
	})
}

// SystemServers are the System servers, and the learned ones when they may override, except while the System Transport is
// encrypted: a learned server has no TLS host name (#4410). One that is pfB-DNS itself (loopback, or one of own, the addresses it
// listens on) is left out, with a warning.
func (f *Facts) SystemServers(s Settings, own, warnings []string) ([]SystemServer, []string) {
	servers := slices.Clone(f.System.Servers)
	if f.System.AllowOverride && s.SystemTransport() == "udp" {
		for _, a := range f.System.DynamicServers {
			servers = append(servers, SystemServer{Address: a})
		}
	}
	servers = slices.DeleteFunc(servers, func(srv SystemServer) bool {
		a, err := netip.ParseAddr(srv.Address)
		if err != nil || !(a.IsLoopback() || slices.Contains(own, a.Unmap().String())) {
			return false
		}
		warnings = append(warnings, fmt.Sprintf("the DNS server %s is pfB-DNS itself; it is not forwarded to", srv.Address))
		return true
	})
	return servers, warnings
}

// Server is one upstream DNS server over Transport (udp, tcp, dot, doh, doq, auto): an address (a port of 0 is the transport's), a
// TLS host name, or both; and DoH's port when it is not the others' (a custom row's HOST:PORT; 0: Addr's).
type Server struct {
	Transport string
	Addr      netip.AddrPort
	Host      string
	DoHPort   uint16
	RelayURL  string
}

// Transports is each transport option of the settings (#4410), as the forwarder names it.
var Transports = map[string]string{"normal": "udp", "auto": "auto", "doq": "doq", "doh": "doh", "dot": "dot", "odoh": "odoh"}

// SystemTransport is the System servers' transport (#4410): the stored option's, plain DNS for any other.
func (s Settings) SystemTransport() string {
	if t, ok := Transports[s.Text("transport")]; ok {
		return t
	}
	return "udp"
}

// Upstream applies the System Transport to a platform server.
func (s DNSServer) Upstream(transport string) (Server, bool) {
	if transport == "odoh" {
		return ODoHServer(s.Address, s.Host, s.RelayURL)
	}
	return UpstreamServer(transport, s.Address, s.Host)
}

// UpstreamServer is one configured upstream over t: an address (a port of 0 is the transport's), a TLS host name, or both.
func UpstreamServer(t, address, host string) (Server, bool) {
	s := Server{Transport: t, Host: strings.TrimSuffix(host, ".")}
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

// CustomRow is one line of the custom server list (#4410): a row's transport option, then its server.
func CustomRow(line string) (Server, bool) {
	option, server, _ := strings.Cut(strings.TrimSpace(line), " ")
	if t, ok := Transports[option]; ok {
		return CustomServer(t, server)
	}
	return Server{}, false
}

// CustomServer is one custom server row's server over t (#4410): its IP address, its hostname, or both (ADDR, HOST, ADDR HOST). With
// Encrypted (Auto) or (DoH) the hostname may carry DoH's port (HOST:PORT); DoQ and DoT ask the same host on their own port.
func CustomServer(t, line string) (Server, bool) {
	if t == "odoh" {
		words := strings.Fields(line)
		if len(words) != 2 {
			return Server{}, false
		}
		return ODoHServer("", words[0], words[1])
	}
	var address, host string
	switch words := strings.Fields(line); {
	case len(words) == 2:
		address, host = words[0], words[1]
	case len(words) == 1 && isAddress(words[0]): // an IP address carries no port: the hostname does, for DoH
		address = words[0]
	case len(words) == 1:
		host = words[0]
	default:
		return Server{}, false
	}
	host, port, withPort := strings.Cut(host, ":")
	s, ok := UpstreamServer(t, address, host)
	if withPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || t != "auto" && t != "doh" {
			return Server{}, false
		}
		s.DoHPort = uint16(p)
	}
	return s, ok
}

// isAddress is an IP address.
func isAddress(a string) bool {
	_, err := netip.ParseAddr(a)
	return err == nil
}

// VIPOnlyFamilies are the IP families whose Resolver VIP stands in for kind's interface addresses (#3694): every family in
// VIP-Only Mode; else only DoH's families whose port is 443, where 443 belongs to the webConfigurator or a reverse proxy.
func (s Settings) VIPOnlyFamilies(kind string) []int {
	if s.Bool("vipOnly") {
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
		port := s.Text(f.key)
		if port == "" {
			port = s.Text("dohPort")
		}
		if p, ok := ListenerPort(port); ok && p == 443 {
			families = append(families, f.family)
		}
	}
	return families
}

// SplitTokens is a stored list's distinct words, split at spaces and commas, in order.
func SplitTokens(list string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// ListenerPort is a stored port: 1-65535 in at most 5 decimal digits.
func ListenerPort(v string) (int, bool) {
	if v == "" || len(v) > 5 || strings.Trim(v, "0123456789") != "" {
		return 0, false
	}
	p, _ := strconv.Atoi(v)
	return p, p >= 1 && p <= 65535
}

// PortOr is the stored port v, or def when v is none.
func PortOr(v string, def int) int {
	if p, ok := ListenerPort(v); ok {
		return p
	}
	return def
}

// Usable is an address a client can be given: valid, no zone, not link-local, not loopback; in its canonical spelling.
func Usable(address string) (string, bool) {
	a, err := netip.ParseAddr(address)
	if err != nil || a.Zone() != "" || a.IsLinkLocalUnicast() || a.IsLoopback() {
		return "", false
	}
	return a.Unmap().String(), true
}

// Addresses are the addresses a listener binds for an interface list, as pfSense's unbound.inc binds them: each interface that is up
// (its addresses), every address of the box for "all" (a wildcard cannot answer from the address queried), nothing for an empty
// list. The Resolver VIPs join them, or in vipOnly families take that family's place; VIP-Only Mode serves the VIPs alone. A list
// that names no usable address gets no VIP unless it is loopback only. The warnings name each token skipped, for the label's listener.
func (f *Facts) Addresses(label string, tokens []string, vipOnly []int, vipOnlyMode bool) ([]string, []string) {
	if vipOnlyMode {
		var out []string
		for _, v := range f.ResolverVIPs {
			out = append(out, v.Address)
		}
		return out, nil
	}
	var listen []string
	var skipped []string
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
			skipped = append(skipped, fmt.Sprintf("%s interface %s is down or disabled; it adds no listener", label, token))
			continue
		}
		found := false
		for _, a := range info.Addresses {
			if u, ok := Usable(a); ok {
				found = true
				if !slices.Contains(listen, u) {
					listen = append(listen, u)
				}
			}
		}
		if !found && token != "all" && token != "lo0" {
			why := fmt.Sprintf("%s interface %q is not a configured interface; it is skipped", label, token)
			if known {
				why = fmt.Sprintf("%s interface %s has no usable address; it adds no listener", label, token)
			}
			skipped = append(skipped, why)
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

// AutoVIPs are the active Resolver VIPs the package created: served on the standard ports.
func (f *Facts) AutoVIPs() []string {
	var out []string
	for _, v := range f.ResolverVIPs {
		if v.Auto {
			out = append(out, v.Address)
		}
	}
	return out
}

// SplitManaged parts addresses into those served on the configured port and the package's VIPs, served on the standard one.
func SplitManaged(addresses, auto []string) (configured, standard []string) {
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
