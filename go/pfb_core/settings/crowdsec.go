package settings

// crowdSecProjection is settings/crowdsec: the CrowdSec bouncer's settings (Firewall > pfBlockerNG > CrowdSec) as config.xml holds
// them, which Core runs the bouncer with (#4303 slice C). It is read-only: the CrowdSec page saves them and tells Core. The bouncer
// checks the URLs, the listen address and the timeout itself, and stays off while one is refused. apiKey is this node's bouncer key.
// tests/core/fixtures/settings_crowdsec_parity.json is the parity fixture; the defaults are what the adapter reads with nothing
// stored.
func crowdSecProjection() Projection {
	text := func(name, value string) Field { return Field{Name: name, Type: TypeString, Default: value} }
	return Projection{ID: "crowdsec", ReadOnly: true, Fields: []Field{
		{Name: "enabled", Type: TypeBool, Default: false},
		text("lapiUrl", ""),
		{Name: "apiKey", Type: TypeString, Default: "", Pattern: `^[\x21-\x7e]{0,256}$`, Secret: true},
		{Name: "logLevel", Type: TypeEnum, Default: "info", Enum: []string{"debug", "info", "warning", "error"}},
		{Name: "spoa", Type: TypeBool, Default: false},
		text("spoaListen", "127.0.0.1:10091"),
		text("appsecUrl", ""),
		text("appsecTimeout", "500ms"),
		{Name: "appsecFailureAction", Type: TypeEnum, Default: "passthrough", Enum: []string{"passthrough", "deny"}},
	}}
}
