package decider

import (
	"errors"
	"os"
	"path/filepath"
)

// initStandard is the module of a fixture folder as the file input built it until Core hosted the decider (#4303): dir's
// pfb_unbound.ini its settings, its manifest and feed files its DNSBL data, its pfb_py_ss.txt its SafeSearch. The data reaches
// the module as it does in Core, through a snapshot file (dir's dnsbl.snapshot): one of no feeds when there is no manifest, as
// the worker writes one, and none when the manifest does not build: the module then serves no DNSBL. An ini that does not read
// is the settings' failure.
func initStandard(_ int, dir, logDir string) (*pfbUnbound, error) {
	opts := Options{ModuleDir: dir, LogDir: logDir, MaxmindDB: maxmindDBPath, Snapshot: filepath.Join(dir, "dnsbl.snapshot")}
	return initModuleWith(opts, func(m *pfbUnbound) (*pfbSettings, *snapshot, error) {
		ini := filepath.Join(dir, "pfb_unbound.ini")
		_ = os.Remove(opts.Snapshot)
		if !isFile(ini) {
			return nil, nil, errors.New("Failed to load ini configuration. Ini file missing.")
		}
		config := newConfigParser()
		if err := config.read(ini); err != nil {
			return nil, nil, err
		}
		set, tables := newModuleSettings(dir), newSnapshot()
		if err := m.loadIniSettings(config, &set, tables); err != nil {
			return nil, nil, err
		}
		if !set.pythonEnable {
			return &set, tables, nil
		}
		m.pfb = set
		build, _ := m.dnsblBuildFromManifestWhy(set.pfbPySources)
		if build == nil && !isFile(set.pfbPySources) {
			build = newBuildResult() // no feeds: the worker's snapshot still carries SafeSearch and the Regex List
		}
		if build == nil {
			return &set, tables, nil
		}
		s := composeSnapshot(build, tables.userRegexDB)
		s.safeSearchDB = map[string]safeSearchEntry{}
		if !m.readSafesearch(s.safeSearchDB) {
			s.safeSearchDB = nil
		}
		if err := writeSnapshotFile(opts.Snapshot, s); err != nil {
			return nil, nil, err
		}
		return &set, tables, nil
	})
}

// boot is initStandard of the module's id.
func boot(moduleDir, logDir string) (*pfbUnbound, error) {
	return initStandard(MODULE_ID, moduleDir, logDir)
}

// maxmindDBPath is the GeoIP database the fixture modules open: none unless a test sets it.
var maxmindDBPath string
