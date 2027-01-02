package settings

// ztaModes are the modes of pfB-ZTA (#5744).
var ztaModes = []string{"off", "tag", "monitor", "enforce"}

// pfbDNSProjection is settings/pfbdns: pfB-DNS's own settings (DNS > General) as config.xml holds them, which Core derives what
// pfB-DNS serves from (#4303, #4298). It is read-only: the DNS page saves them and tells Core. Lists of interfaces are the stored
// text (tokens split at spaces and commas) and ports the stored text, which Core checks itself. customServers holds one server row per
// line: its transport (#4410: normal, auto, doq, doh or dot, as transport, which is the System servers'), then an IP address, a host
// name (with Encrypted (Auto) or (DoH) optionally host:port, DoH's port), or both. tests/core/fixtures/settings_pfbdns_parity.json is the
// parity fixture; the defaults are what the adapter reads with nothing stored.
func pfbDNSProjection() Projection {
	text := func(name, value string) Field { return Field{Name: name, Type: TypeString, Default: value} }
	limit := func(name string, value, least, most int64) Field {
		return Field{Name: name, Type: TypeInt, Default: value, Min: &least, Max: &most}
	}
	return Projection{ID: "pfbdns", ReadOnly: true, Fields: []Field{
		text("interfaces", "all"),
		{Name: "dot", Type: TypeBool, Default: false},
		{Name: "doh", Type: TypeBool, Default: false},
		{Name: "doq", Type: TypeBool, Default: false},
		text("dotPort", "853"), text("dohPort", "4443"), text("doqPort", "853"), text("dotPort6", ""), text("dohPort6", ""), text("doqPort6", ""),
		text("dotInterfaces", "all"), text("dohInterfaces", "all"), text("doqInterfaces", "all"),
		text("dohTrusted", ""),
		text("dnsName", ""),
		{Name: "ddr", Type: TypeBool, Default: false},
		text("ddrDoH443Interfaces", ""),
		{Name: "vipOnly", Type: TypeBool, Default: false},
		{Name: "mode", Type: TypeEnum, Default: "unbound", Enum: []string{"unbound", "standalone"}},
		{Name: "servers", Type: TypeEnum, Default: "system", Enum: []string{"system", "custom"}},
		text("customServers", ""),
		{Name: "ztaMode", Type: TypeEnum, Default: "off", Enum: ztaModes},
		text("ztaInterfaces", ""), text("ztaExempt", ""),
		{Name: "transport", Type: TypeEnum, Default: "normal", Enum: []string{"normal", "auto", "doq", "doh", "dot", "odoh"}},
		{Name: "unboundFallback", Type: TypeBool, Default: true}, // off (#6528): Unbound mode asks no other server while Unbound does not answer
		limit("secondServerDelayMs", 100, 0, 5000),
		{Name: "cacheMaxTime", Type: TypeInt, Default: int64(3600), Min: new(int64(0)), Max: new(int64(604800))},
		{Name: "cacheSize", Type: TypeInt, Default: int64(10000), Min: new(int64(0)), Max: new(int64(1000000))},
		// what it serves at once (#5728); idleTimeout is in seconds, and longer than a TLS handshake (10 s) or a query (11 s) may take
		limit("udpQueries", 512, 16, 4096), limit("tcpQueries", 512, 16, 4096), limit("dohDoqQueries", 512, 16, 4096),
		limit("tcpConnections", 128, 8, 1024), limit("dohConnections", 128, 8, 1024), limit("doqConnections", 128, 8, 1024),
		limit("connectionQueries", 32, 1, 100), limit("idleTimeout", 30, 15, 300),
	}}
}
