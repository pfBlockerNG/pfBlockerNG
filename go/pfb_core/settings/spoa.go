package settings

// spoaProjection is settings/spoa: what Core's one SPOA listener answers from pfBlockerNG's IP lists (#4454): whether it does
// (enabled, the IP page's ip/spoa_enable, the switch CrowdSec's spoa shares since #4749) and from which aliases (a
// comma-separated filter of names of at most 64 characters each, as the IP page takes them, the whitespace around each
// stripped by the adapter; empty: every deny alias). It is read-only: the IP page saves
// it and tells Core, which applies it at once. tests/core/fixtures/settings_spoa_parity.json is the parity fixture.
func spoaProjection() Projection {
	return Projection{ID: "spoa", ReadOnly: true, Fields: []Field{
		{Name: "enabled", Type: TypeBool, Default: false},
		{Name: "aliases", Type: TypeString, Default: "", Pattern: `^(?:[A-Za-z0-9_-]{1,64}(?:,[A-Za-z0-9_-]{1,64})*)?$`},
		{Name: "unlimitedPermits", Type: TypeString, Default: "", Pattern: `^(?:[A-Za-z0-9_-]{1,64}(?:,[A-Za-z0-9_-]{1,64})*)?$`},
		{Name: "permitBeforeCrowdsec", Type: TypeBool, Default: false},
	}}
}
