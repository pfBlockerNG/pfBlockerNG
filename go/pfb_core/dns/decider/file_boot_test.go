package decider

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// initStandard is the module of a fixture folder as the file input built it until Core hosted the decider (#4303): dir's
// pfb_unbound.ini its settings, its manifest and feed files its DNSBL data, its pfb_py_ss.txt its SafeSearch. The data reaches
// the module as it does in Core, through a snapshot file (dir's dnsbl.snapshot): one of no feeds when there is no manifest, as
// the worker writes one, and none when the manifest does not build: the module then serves no DNSBL. An ini that does not read
// is the settings' failure.
func initStandard(_ int, dir, logDir string) (*pfbUnbound, error) {
	opts := Options{StatsDir: dir, LogDir: logDir, MaxmindDB: maxmindDBPath, Snapshot: filepath.Join(dir, "dnsbl.snapshot")}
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
		sources := filepath.Join(dir, "pfb_py_sources.json")
		build, _ := m.dnsblBuildFromManifestWhy(sources)
		if build == nil && !isFile(sources) {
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

// fixtureFile is the file name of a fixture module's folder, which holds its files beside its statistics databases.
func (m *pfbUnbound) fixtureFile(name string) string { return filepath.Join(m.statsDir, name) }

// pslPaths is the PSL authority file each test module builds with (pfb["pfb_py_psl"]) when a test sets one; else a fixture
// module's dnsbl_psl, and none for a module of no folder.
var pslPaths sync.Map

func (m *pfbUnbound) setPSL(path string) { pslPaths.Store(m, path) }

func (m *pfbUnbound) pslPath() string {
	if path, ok := pslPaths.Load(m); ok {
		return path.(string)
	}
	if m.statsDir == "" {
		return ""
	}
	return m.fixtureFile("dnsbl_psl")
}

// maxmindDBPath is the GeoIP database the fixture modules open: none unless a test sets it.
var maxmindDBPath string
