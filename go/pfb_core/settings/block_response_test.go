package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The six values that `logging` had before #6583, and the VIP response (#4060), as the two settings that replace it.
var oldLogging = []struct {
	old, response string
	log           bool
}{
	{"disabled_log", "null", true}, {"disabled", "null", false}, {"nxdomain_log", "nxdomain", true}, {"nxdomain", "nxdomain", false},
	{"nodata_log", "nodata", true}, {"nodata", "nodata", false}, {"enabled", "null", true},
}

// blockSettings is a store's global setting, its one DNSBL group and its one Group Policy.
func blockSettings(t *testing.T, st *Store) map[string]map[string]any {
	t.Helper()
	global := projection(t, get(t, st), "policy/dnsbl").Value
	return map[string]map[string]any{"the global setting": global, "a group": items(global, "groups")[0],
		"a policy": items(projection(t, get(t, st), "policy/clients").Value, "policies")[0]}
}

// storeWithLogging is a store of the version before #6583, in which fields say how blocks are answered and logged in each of the three places.
func storeWithLogging(t *testing.T, fields string) string {
	t.Helper()
	return writeStore(t, `{"format":1,"revision":5,"projections":{`+
		`"feeds/dnsbl":{"values":{"groups":[{"name":"Ads","action":"unbound"}]}},`+
		`"policy/dnsbl":{"values":{`+fields+`,"groups":[{"name":"Ads",`+fields+`}]}},`+
		`"policy/clients":{"values":{"userGroups":[{"id":"g","name":"G","networks":[{"network":"192.0.2.0/24"}]}],"policies":[`+
		`{"id":"p","name":"P","enabled":true,"userGroups":[{"group":"g"}],"dnsblGroups":[{"group":"Ads"}],`+fields+`}]}}}}`)
}

// Scenario (#6583): a store with the one setting `logging` loads with each value as the two settings that it stood for, and the next save
// stores these alone.
func TestOpenSplitsTheOldLoggingInTwoSettings(t *testing.T) {
	for _, c := range oldLogging {
		t.Run(c.old, func(t *testing.T) {
			dir := storeWithLogging(t, `"logging":"`+c.old+`"`)
			for _, when := range []string{"loaded", "saved and loaded again"} {
				st, err := Open(dir, Production())
				if err != nil {
					t.Fatalf("%s: %v", when, err)
				}
				for where, got := range blockSettings(t, st) {
					if _, old := got["logging"]; old || got["blockResponse"] != c.response || got["logBlocks"] != c.log {
						t.Errorf("%s, %s reads as %s, want blockResponse %s and logBlocks %t alone", when, where, jsonOf(t, got), c.response, c.log)
					}
				}
				if _, err := st.Save(t.Context(), changes(t, `{"policy/dnsbl": {"top1m": true}}`)); err != nil {
					t.Fatal(err)
				}
				if raw, err := os.ReadFile(filepath.Join(dir, storeFile)); err != nil || strings.Contains(string(raw), `"logging"`) {
					t.Fatalf("%s, the saved store holds the old field (%v): %s", when, err, raw)
				}
			}
		})
	}
}

// Scenario (#6583): a new field wins over the old one, and a missing one comes from the old one.
func TestOpenTakesANewFieldBeforeTheOldLogging(t *testing.T) {
	for _, c := range []struct {
		fields, response string
		log              bool
	}{
		{`"logging":"nxdomain","blockResponse":"nodata"`, "nodata", false},
		{`"logging":"nxdomain","logBlocks":true`, "nxdomain", true},
		{`"logging":"nxdomain","blockResponse":"null","logBlocks":true`, "null", true},
	} {
		st, err := Open(storeWithLogging(t, c.fields), Production())
		if err != nil {
			t.Fatalf("%s: %v", c.fields, err)
		}
		for where, got := range blockSettings(t, st) {
			if got["blockResponse"] != c.response || got["logBlocks"] != c.log {
				t.Errorf("%s, %s reads as %s, want blockResponse %s and logBlocks %t", c.fields, where, jsonOf(t, got), c.response, c.log)
			}
		}
	}
}

// Scenario (#6583): a load refuses a value that no version ever wrote, and the API refuses the old field whatever its value.
func TestTheOldLoggingIsRefusedWhereNoVersionWroteIt(t *testing.T) {
	for _, value := range []string{`"nxdomain_logs"`, `"default"`, `true`} {
		if _, err := Open(storeWithLogging(t, `"logging":`+value), Production()); err == nil || !strings.Contains(err.Error(), "logging: no such field") {
			t.Errorf("Open of logging %s = %v, want an error that names the field", value, err)
		}
	}
	st, _ := initialized(t)
	for change, field := range map[string]string{
		`{"policy/dnsbl": {"logging": "nxdomain"}}`:                                         "policy/dnsbl.logging",
		`{"policy/dnsbl": {"groups": [{"name": "g", "logging": "nxdomain"}]}}`:              "policy/dnsbl.groups[0].logging",
		`{"policy/clients": {"policies": [{"id": "p", "name": "P", "logging": "nodata"}]}}`: "policy/clients.policies[0].logging",
	} {
		errs := validationErr(t, "Validate", st.Validate(changes(t, change)))
		if len(errs) == 0 || errs[0].Field != field || errs[0].Code != "unknown_field" {
			t.Errorf("Validate of %s = %v, want %s unknown", change, errs, field)
		}
	}
}
