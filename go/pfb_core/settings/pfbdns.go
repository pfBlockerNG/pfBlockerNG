package settings

// pfbDNSProjection is settings/pfbdns: pfB-DNS's own settings (DNS > General) as config.xml holds them, which Core derives what
// pfB-DNS serves from (#4303, #4298). It is read-only: the DNS page saves them and tells Core. Lists of interfaces are the stored
// text (tokens split at spaces and commas) and ports the stored text, which Core checks itself. customServers holds one server per
// line: an address, an address and its TLS host name, or a host name alone. tests/core/fixtures/settings_pfbdns_parity.json is the
// parity fixture.
func pfbDNSProjection() Projection {
	text := func(name string) Field { return Field{Name: name, Type: TypeString, Default: ""} }
	return Projection{ID: "pfbdns", ReadOnly: true, Fields: []Field{
		text("interfaces"),
		{Name: "dot", Type: TypeBool, Default: false},
		{Name: "doh", Type: TypeBool, Default: false},
		{Name: "doq", Type: TypeBool, Default: false},
		text("dotPort"), text("dohPort"), text("doqPort"), text("dotPort6"), text("dohPort6"), text("doqPort6"),
		text("dotInterfaces"), text("dohInterfaces"), text("doqInterfaces"),
		text("dohTrusted"),
		text("dnsName"),
		{Name: "ddr", Type: TypeBool, Default: false},
		text("ddrDoH443Interfaces"),
		{Name: "vipOnly", Type: TypeBool, Default: false},
		{Name: "mode", Type: TypeEnum, Default: "unbound", Enum: []string{"unbound", "standalone"}},
		{Name: "servers", Type: TypeEnum, Default: "system", Enum: []string{"system", "custom"}},
		text("customServers"),
		{Name: "transport", Type: TypeEnum, Default: "normal", Enum: []string{"normal", "dot", "doh", "doq"}},
		{Name: "cacheMaxTime", Type: TypeInt, Default: int64(3600), Min: new(int64(0)), Max: new(int64(604800))},
		{Name: "cacheSize", Type: TypeInt, Default: int64(10000), Min: new(int64(0)), Max: new(int64(1000000))},
	}}
}
