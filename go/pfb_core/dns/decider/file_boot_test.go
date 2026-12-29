package decider

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// initStandard is the module of a fixture folder as the file input built it until Core hosted the decider (#4303): dir's
// pfb_unbound.ini its settings (settingsFromIni), its manifest and feed files its DNSBL data, its pfb_py_ss.txt its SafeSearch. The data reaches
// the module as it does in Core, through a snapshot file (dir's dnsbl.snapshot): one of no feeds when there is no manifest, as
// the worker writes one, and none when the manifest does not build: the module then serves no DNSBL. An ini that does not read
// is the settings' failure.
func initStandard(_ int, dir, logDir string) (*pfbUnbound, error) {
	opts := Options{StatsDir: dir, LogDir: logDir, MaxmindDB: maxmindDBPath, Snapshot: filepath.Join(dir, "dnsbl.snapshot")}
	return initModuleWith(opts, func(m *pfbUnbound) (*pfbSettings, *snapshot, error) {
		_ = os.Remove(opts.Snapshot)
		text, err := os.ReadFile(filepath.Join(dir, "pfb_unbound.ini"))
		if err != nil {
			return nil, nil, err
		}
		set, tables, err := m.settingsFromIni(string(text), dir)
		if err != nil || !set.pythonEnable {
			return set, tables, err
		}
		m.pfb = *set
		sources := filepath.Join(dir, "pfb_py_sources.json")
		build, _ := m.dnsblBuildFromManifestWhy(sources)
		if build == nil && !isFile(sources) {
			build = newBuildResult() // no feeds: the worker's snapshot still carries SafeSearch and the Regex List
		}
		if build == nil {
			return set, tables, nil
		}
		regexDBUpdate(tables.userRegexDB, build.userRegexDB) // the list's rules were read before the feeds'
		build.userRegexDB = tables.userRegexDB
		s := composeSnapshot(build)
		s.safeSearchDB = map[string]safeSearchEntry{}
		if !m.readSafesearch(s.safeSearchDB) {
			s.safeSearchDB = nil
		}
		if err := writeSnapshotFile(opts.Snapshot, s); err != nil {
			return nil, nil, err
		}
		return set, tables, nil
	})
}

// pythonRegexList is the Regex List that the Python module had, which the oracles and the fixtures hold: the user's blocks, reported as DNSBL_Regex.
func pythonRegexList(entries []userRegexEntry, capped bool) *regexDB {
	db := dnsblCompileUserRegex(entries, capped)
	for _, entry := range db.items() {
		entry.band, entry.groupOwner, entry.groupOrigin = PRIO_USER_BLOCK, "DNSBL_Regex", "builtin"
	}
	return db
}

// iniSwitches is the dns setting of each on/off option of a fixture's [MAIN] section.
var iniSwitches = map[string]string{
	"metrics_client_ip": "metricsClientIp", "python_reply": "replyLogging", "python_tld_wildcard": "tldWildcard",
	"psl_include_private": "pslIncludePrivate", "psl_allow_private": "pslAllowPrivate", "python_idn_block_malicious": "idnBlockMalicious",
	"python_idn_escalate_suspicious": "idnEscalateSuspicious", "python_cname": "cnameValidation", "python_control": "control",
	"python_control_legacy": "controlLegacy", "regex_cap": "regexCap",
}

// settingsFromIni is the settings and tables of a fixture's pfb_unbound.ini, the form the parity corpus and the oracles keep their
// settings in: its options put into Core's projections, which the module reads as it does in Core (issue #4356). An option the ini
// lacks has the module's default. An ini without python_enable on is a module that loads no list, as one whose settings did not read.
func (m *pfbUnbound) settingsFromIni(text, statsDir string) (*pfbSettings, *snapshot, error) {
	dns, policy := coretest.Settings()
	dns["replyLogging"] = false
	var noAAAA, bypass []any
	enabled, section, regexList := false, "", ""
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			continue
		}
		option, value, _ := strings.Cut(line, "=")
		option, value = strings.TrimSpace(option), strings.TrimSpace(value)
		on := value == "true" || value == "on"
		name, isSwitch := iniSwitches[option]
		if section == "MAIN" && (isSwitch || option == "python_enable" || option == "tld_allow") && !on && value != "false" && value != "off" {
			return nil, nil, fmt.Errorf("the fixture's ini has %s = %q", option, value)
		}
		switch {
		case section == "noAAAA":
			domain, flag, _ := strings.Cut(value, ",")
			switch flag {
			case "0":
			case "1":
				domain = "." + domain
			default:
				return nil, nil, fmt.Errorf("the fixture's ini has a noAAAA row %q", value)
			}
			noAAAA = append(noAAAA, map[string]any{"domain": domain})
		case section == "GP_Bypass_List":
			bypass = append(bypass, map[string]any{"cidr": value})
		case section != "MAIN":
			return nil, nil, fmt.Errorf("the fixture's ini has a section %q", section)
		case isSwitch:
			dns[name] = on
		case option == "python_enable":
			enabled = on
		case option == "idn_mode":
			dns["idnMode"] = value
		case option == "psl_feed_private_policy":
			dns["pslFeedPrivatePolicy"] = value
		case option == "psl_feed_icann_policy":
			dns["pslFeedIcannPolicy"] = value
		case option == "decisiondb_max":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return nil, nil, err
			}
			dns["decisionCacheMax"] = n
		case option == "tld_allow":
			policy["tldAllow"] = on
		case option == "tld_allow_list":
			policy["tldAllowGtld"] = items("tld", strings.Split(value, ",")...)
		case option == "regex_list":
			patterns, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				return nil, nil, err
			}
			regexList = string(patterns)
		case option == "python_blocking", option == "dnsbl_ipv4", option == "dnsbl_ipv6": // options the Python module had: not settings of pfB-DNS
		default:
			return nil, nil, fmt.Errorf("the fixture's ini has an option %q", option)
		}
	}
	dns["noAaaa"], dns["noAaaaList"] = len(noAAAA) > 0, append([]any{}, noAAAA...)
	dns["groupPolicy"], dns["groupPolicyBypassList"] = len(bypass) > 0, append([]any{}, bypass...)
	set, tables, err := m.settingsFromProjections(dns, policy, statsDir)
	if err == nil {
		tables.userRegexDB = pythonRegexList(loadUserRegexEntries(regexList), set.regexCap)
		set.pythonBlacklist = set.pythonBlacklist || tables.userRegexDB.len() > 0
	}
	if err == nil && !enabled {
		set.pythonEnable, set.pythonBlacklist, set.noAAAADB, set.gpListDB = false, false, false, false
		tables = newSnapshot()
	}
	return set, tables, err
}

// boot is initStandard of the module's id.
func boot(statsDir, logDir string) (*pfbUnbound, error) {
	return initStandard(MODULE_ID, statsDir, logDir)
}

// fixtureFile is the file name of a fixture module's folder, which holds its files beside its statistics databases.
func (m *pfbUnbound) fixtureFile(name string) string { return filepath.Join(m.statsDir, name) }

// pslPath is the PSL authority file a test module builds with (pfb["pfb_py_psl"]): its folder's dnsbl_psl, and none for a
// module of no folder.
func (m *pfbUnbound) pslPath() string {
	if m.statsDir == "" {
		return ""
	}
	return m.fixtureFile("dnsbl_psl")
}

// maxmindDBPath is the GeoIP database the fixture modules open: none unless a test sets it.
var maxmindDBPath string
