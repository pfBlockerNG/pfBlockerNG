package settings

// maintenanceProjection is settings/maintenance: what Core's timed lanes decide from, as the Outpost reads it from its
// configuration and the box. It is read-only: Core never changes any of it, so a change set that names it is refused.
// scheduledWorkDisabled is the platform's scheduled-work off switch being present. feedCatalogUpdates is
// how Core follows the feeds repository (feedbundle.Kept). A counter cadence the Outpost cannot read
// as never, daily or weekly is never. tests/core/fixtures/settings_maintenance_parity.json is the parity fixture.
func maintenanceProjection() Projection {
	cadence := []string{"never", "daily", "weekly"}
	fields := []Field{
		{Name: "enabled", Type: TypeBool, Default: false},
		{Name: "scheduledWorkDisabled", Type: TypeBool, Default: false},
		{Name: "metricsExport", Type: TypeBool, Default: false},
		{Name: "clearIpCounters", Type: TypeEnum, Default: "never", Enum: cadence},
		{Name: "clearDnsblCounters", Type: TypeEnum, Default: "never", Enum: cadence},
		{Name: "feedCatalogUpdates", Type: TypeEnum, Default: "notify", Enum: []string{"notify", "auto", "off"}}, // #5692
	}
	// issue #4450: the caps of the logs Core trims, each from the General page's setting for that log: a line count (0: no
	// limit) and an age in days (0: off), as pfb_log_max_lines() and pfb_log_max_days() read them, and the margin both get
	for _, log := range []string{"Log", "Errlog", "Extraslog", "Dnslog", "Dnsreplylog", "DnsblParseErr", "IpParseErr",
		"IpBlocklog", "IpPermitlog", "IpMatchlog", "Unilog"} {
		fields = append(fields,
			Field{Name: "logMaxLines" + log, Type: TypeInt, Default: int64(20000), Min: new(int64(0))},
			Field{Name: "logMaxDays" + log, Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(3650000))})
	}
	fields = append(fields, Field{Name: "logTrimMarginPct", Type: TypeInt, Default: int64(0), Min: new(int64(0)), Max: new(int64(1000))})
	return Projection{ID: "maintenance", ReadOnly: true, Fields: fields}
}
