package settings

// pfbDNSProjection is settings/pfbdns: pfB-DNS's own settings (DNS > General) as config.xml holds them, which Core derives what
// pfB-DNS serves from (#4303, #4298). It is read-only: the DNS page saves them and tells Core. Lists of interfaces are the stored
// text (tokens split at spaces and commas) and ports the stored text, which Core checks itself. customServers holds one server row per
// line: its transport (#4410: normal, auto, doq, doh or dot, as transport, which is the System servers'), then an IP address, a host
// name (with Encrypted (Auto) or (DoH) optionally host:port, DoH's port), or both. tests/core/fixtures/settings_pfbdns_parity.json is the
// parity fixture; the defaults are what the adapter reads with nothing stored.
func pfbDNSProjection() Projection {
	text := func(name, value string) Field { return Field{Name: name, Type: TypeString, Default: value} }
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
		{Name: "transport", Type: TypeEnum, Default: "normal", Enum: []string{"normal", "auto", "doq", "doh", "dot"}},
		{Name: "cacheMaxTime", Type: TypeInt, Default: int64(3600), Min: new(int64(0)), Max: new(int64(604800))},
		{Name: "cacheSize", Type: TypeInt, Default: int64(10000), Min: new(int64(0)), Max: new(int64(1000000))},
	}}
}
