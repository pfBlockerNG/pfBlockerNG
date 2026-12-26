package settings

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #5907: MaxMind requires current data, so no setting keeps old country data. The switch that stopped the country lists' download is
// retired: a store that still holds it loads without it, whatever its value, and the API takes it from no one.
func TestTheRetiredMaxMindCSVSwitchIsIgnoredWhereStored(t *testing.T) {
	for _, stored := range []string{`true`, `false`, `"on"`} {
		dir := writeStore(t, `{"format":1,"revision":3,"projections":{"extras":{"values":{"maxmindAccount":"12","maxmindCsvDisabled":`+stored+`}}}}`)
		st, err := Open(dir, Production())
		if err != nil {
			t.Fatalf("%s: Open of a store holding the retired switch: %v", stored, err)
		}
		extras := projection(t, get(t, st), "extras").Value
		if _, ok := extras["maxmindCsvDisabled"]; ok || extras["maxmindAccount"] != "12" {
			t.Errorf("%s: extras read as %s, want no switch and the account kept", stored, jsonOf(t, extras))
		}
		if _, err := st.Save(t.Context(), changes(t, `{"extras": {"maxmindLocale": "de"}}`)); err != nil {
			t.Fatalf("%s: a save after the load: %v", stored, err)
		}
		if raw, err := os.ReadFile(filepath.Join(dir, storeFile)); err != nil || strings.Contains(string(raw), "maxmindCsvDisabled") {
			t.Errorf("%s: the saved store still holds the switch (%v)", stored, err)
		}
		change := changes(t, `{"extras": {"maxmindCsvDisabled": false}}`)
		_, saved := st.Save(t.Context(), change)
		for call, err := range map[string]error{"Save": saved, "Validate": st.Validate(change)} {
			var refused *ValidationError
			if !errors.As(err, &refused) || len(refused.Fields) != 1 || refused.Fields[0].Code != "unknown_field" {
				t.Errorf("%s: %s of the switch = %v, want unknown_field alone", stored, call, err)
			}
		}
	}
}
