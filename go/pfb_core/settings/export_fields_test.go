package settings

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The sanitized export of the Outpost (issue #1485) writes a text setting only when its table gives it a class. This fixture names every
// text setting of the schema, true for a secret: PfbDiagExportTest holds the table to it, and this test holds it to the schema.
func TestExportFieldsFixture(t *testing.T) {
	got := map[string]bool{}
	var walk func(path string, fields []Field)
	walk = func(path string, fields []Field) {
		for _, f := range fields {
			switch f.Type {
			case TypeString, TypeEnum:
				got[path+"."+f.Name] = f.Secret
			case TypeList:
				walk(path+"."+f.Name, f.Items)
			}
		}
	}
	for _, p := range Production().Projections {
		walk(p.ID, p.Fields)
	}
	const file = "../../../tests/core/fixtures/settings_text_fields.json"
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		text, _ := json.MarshalIndent(got, "", "\t")
		t.Errorf("%s is not the schema's text settings; it must be:\n%s", strings.TrimPrefix(file, "../../../"), text)
	}
}
