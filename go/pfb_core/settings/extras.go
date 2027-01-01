package settings

// extrasProjection is settings/extras (issue #4031): what the Extras stage of an Update reads of the package settings, the
// sources of the country and the ASN data, the MaxMind account, key and locale, the IPinfo and IP2Location tokens, the TOP1M provider and its
// token, and the Database Download Timeout, the limit of one Extras pass (issue #6431). The key and the three tokens are secrets. tests/core/fixtures/settings_extras_parity.json is the parity fixture.
func extrasProjection() Projection {
	const (
		word  = `^[A-Za-z0-9_]*$`
		token = `^[^\p{C}]*$` // it goes into a URL or an HTTP header
	)
	zero := []string{"0"} // the Outpost reads a stored 0 as none, so it stores none
	return Projection{ID: "extras", Fields: []Field{
		{Name: "countryProvider", Type: TypeEnum, Default: "maxmind", Enum: []string{"maxmind", "ipinfo", "ip2location"}},
		{Name: "asnProvider", Type: TypeEnum, Default: "ipinfo", Enum: []string{"ipinfo", "ip2location"}},
		{Name: "maxmindAccount", Type: TypeString, Default: "", Pattern: word, Reserved: zero, Trim: true},
		{Name: "maxmindKey", Type: TypeString, Default: "", Pattern: word, Reserved: zero, Secret: true, Trim: true},
		{Name: "maxmindLocale", Type: TypeEnum, Default: "en", Enum: []string{"en", "fr", "pt-BR", "de", "ja", "zh-CN", "es"}},
		{Name: "ipinfoToken", Type: TypeString, Default: "", Pattern: token, Reserved: zero, Secret: true, Trim: true},
		{Name: "ip2locationToken", Type: TypeString, Default: "", Pattern: token, Reserved: zero, Secret: true, Trim: true},
		{Name: "top1mProvider", Type: TypeEnum, Default: "tranco", Enum: []string{"tranco", "cisco", "openpagerank", "majestic", "cloudflare"}},
		{Name: "top1mToken", Type: TypeString, Default: "", Pattern: token, Secret: true, Trim: true},
		{Name: "passTimeoutSeconds", Type: TypeInt, Default: int64(1800), Min: new(int64(60)), Max: new(int64(7200))},
	}, Retired: []string{"maxmindCsvDisabled"}} // #5907: MaxMind requires current data
}
