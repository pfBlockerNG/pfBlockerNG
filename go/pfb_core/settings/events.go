package settings

// eventsProjection is settings/events: what Core makes its event logs by (#4724, go/pfb_core/eventlog). It is read-only: the pages save
// the settings and tell Core. syslog is the export of the security events, rdns and asn the lookups of the addresses' host names and
// AS, and etHeader what the name of an ET IQRisk feed holds ("": none is named by its category).
// tests/core/fixtures/settings_events_parity.json is the parity fixture.
func eventsProjection() Projection {
	return Projection{ID: "events", ReadOnly: true, Fields: []Field{
		{Name: "syslog", Type: TypeBool, Default: false},
		{Name: "rdns", Type: TypeBool, Default: false},
		{Name: "asn", Type: TypeBool, Default: false},
		{Name: "etHeader", Type: TypeString, Default: ""},
	}}
}
