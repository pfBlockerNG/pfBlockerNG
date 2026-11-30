// The RAM gate of ADR-10's live DNSBL update, which the Update worker's snapshot build keeps (snapshot_file.go), and the
// composition of a build's tables into a snapshot.
package decider

// RELOAD_BYTES_PER_ENTRY is the steady-state retained bytes per matcher entry (ADR-05 3a / ADR-10 spike: 274-276), which
// projects the both-resident transient of a build; RELOAD_RAM_HEADROOM_BYTES is what the projection must leave free.
const (
	RELOAD_BYTES_PER_ENTRY    = 276
	RELOAD_RAM_HEADROOM_BYTES = 64 * 1024 * 1024
)

// reloadRAMGateOK is _reload_ram_gate_ok: whether the both-resident transient of a rebuild for entryCount entries (2 x
// entryCount x 276 bytes) plus the headroom fits total physical RAM. Unknown RAM declines, fail closed.
func reloadRAMGateOK(entryCount int, totalRAM func() (uint64, bool)) bool {
	total, ok := totalRAM()
	if !ok {
		return false
	}
	return total >= reloadProjectedBytes(entryCount)+RELOAD_RAM_HEADROOM_BYTES
}

func reloadProjectedBytes(entryCount int) uint64 {
	return 2 * uint64(max(entryCount, 0)) * RELOAD_BYTES_PER_ENTRY
}

// composeSnapshot is a new snapshot of build's tables, with the user regex of the settings (the ini's [MAIN] regex_list) put
// before the build's Custom_List rows.
func composeSnapshot(build *buildResult, userRegex *regexDB) *snapshot {
	next := newSnapshot()
	next.dataDB, next.zoneDB, next.feedGroupIndexDB, next.whiteDB = build.dataDB, build.zoneDB, build.feedGroupIndexDB, build.whiteDB
	next.pslRules, next.builtinLogFlag, next.rejects = build.pslRules, build.builtinLogFlag, build.rejects
	regexDBUpdate(next.regexDB, build.regexDB)
	regexDBUpdate(next.allowRegexDB, build.allowRegexDB)
	// The user regex of the ini come first; the Custom_List rows of the manifest follow them.
	regexDBUpdate(next.userRegexDB, userRegex)
	regexDBUpdate(next.userRegexDB, build.userRegexDB)
	regexDBUpdate(next.userAllowRegexDB, build.userAllowRegexDB)
	next.importantRules = build.importantRules || next.userRegexDB.len() > 0
	return next
}
