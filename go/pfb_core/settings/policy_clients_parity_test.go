package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type policyClientsCase struct {
	ID            string          `json:"id"`
	Description   string          `json:"description"`
	Stored        json.RawMessage `json:"stored"`
	Raw           string          `json:"raw"`
	Unreadable    bool            `json:"unreadable"`
	PolicyClients map[string]any  `json:"policyClients"`
}

type policyClientsFixture struct {
	Schema     int                 `json:"schema"`
	Projection string              `json:"projection"`
	Defaults   map[string]any      `json:"defaults"`
	Cases      []policyClientsCase `json:"cases"`
	Refused    []struct {
		ID            string         `json:"id"`
		Description   string         `json:"description"`
		PolicyClients map[string]any `json:"policyClients"`
		Field         string         `json:"field"`
		Adapter       bool           `json:"adapter"` // the adapter refuses it too
	} `json:"refused"`
}

// The parity fixture of settings/policy/clients (issue #1621): tests/core/fixtures/settings_policy_clients_parity.json, which
// tests/php/CoreSettingsPolicyClientsParityTest.php holds the settings adapter to.
func loadPolicyClientsFixture(t *testing.T) policyClientsFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_policy_clients_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc policyClientsFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || doc.Projection != "policy/clients" || len(doc.Defaults) == 0 || len(doc.Cases) == 0 || len(doc.Refused) == 0 {
		t.Fatalf("fixture schema %d, projection %q, %d defaults, %d cases, %d refused", doc.Schema, doc.Projection, len(doc.Defaults), len(doc.Cases), len(doc.Refused))
	}
	return doc
}

func (d policyClientsFixture) over(over map[string]any) map[string]any {
	values := maps.Clone(d.Defaults)
	maps.Copy(values, over)
	return values
}

func TestPolicyClientsIsWritableAndStartsEmpty(t *testing.T) {
	doc := loadPolicyClientsFixture(t)
	st, _ := initialized(t)
	got, err := st.GetClear("policy/clients")
	if err != nil {
		t.Fatal(err)
	}
	if have, want := jsonOf(t, got), jsonOf(t, doc.Defaults); have != want {
		t.Errorf("a new store holds %s, want %s", have, want)
	}
}

func TestPolicyClientsReadsWhatTheAdapterAnswersAndSavesIt(t *testing.T) {
	doc := loadPolicyClientsFixture(t)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			want := jsonOf(t, doc.over(c.PolicyClients))
			loaded, err := Load(newRefreshBackend(1, map[string]map[string]any{"policy/clients": doc.over(c.PolicyClients)}), Production())
			if err != nil {
				t.Fatal(err)
			}
			saved, _ := initialized(t)
			if _, err := saved.Save(t.Context(), 1, changes(t, `{"policy/clients": `+want+`, "feeds/dnsbl": {"groups": [{"name": "Ads", "action": "unbound"}]},
				"schedule": {"categoryUpdates": true, "categoryProviders": [{"id": "ut1", "title": "UT1", "selected": true}]}}`)); err != nil {
				t.Fatalf("the save is refused: %v", err)
			}
			for how, st := range map[string]*Store{"loaded": loaded, "saved": saved} {
				got, err := st.GetClear("policy/clients")
				if err != nil {
					t.Fatal(err)
				}
				if have := jsonOf(t, got); have != want {
					t.Errorf("%s %s, want %s", how, have, want)
				}
			}
		})
	}
}

func TestPolicyClientsRefusesWhatTheFixtureRefusesAndNamesTheField(t *testing.T) {
	doc := loadPolicyClientsFixture(t)
	for _, c := range doc.Refused {
		t.Run(c.ID, func(t *testing.T) {
			st, _ := initialized(t)
			_, err := st.Save(t.Context(), 1, changes(t, `{"policy/clients": `+jsonOf(t, c.PolicyClients)+`}`))
			var invalid *ValidationError
			if !errors.As(err, &invalid) {
				t.Fatalf("not refused: %v", err)
			}
			if len(invalid.Fields) != 1 || invalid.Fields[0].Field != "policy/clients."+c.Field {
				t.Errorf("refused at %v, want only policy/clients.%s", invalid.Fields, c.Field)
			}
		})
	}
}

// A save of one list is held to the lists it leaves out: here the group a policy names goes, and the policy stays.
func TestPolicyClientsChecksAPartialSaveAgainstTheRest(t *testing.T) {
	doc := loadPolicyClientsFixture(t)
	i := slices.IndexFunc(doc.Cases, func(c policyClientsCase) bool { return c.ID == "every-field" })
	st, err := Load(newRefreshBackend(1, map[string]map[string]any{"policy/clients": doc.Cases[i].PolicyClients}), Production())
	if err != nil {
		t.Fatal(err)
	}
	var invalid *ValidationError
	if err := st.Validate(changes(t, `{"policy/clients": {"userGroups": []}}`)); !errors.As(err, &invalid) || len(invalid.Fields) != 3 ||
		invalid.Fields[0].Field != "policy/clients.policies[0].userGroups[0].group" {
		t.Errorf("removing a group that policies name: %v", err)
	}
	if err := st.Validate(changes(t, `{"policy/clients": {"policies": []}}`)); err != nil {
		t.Errorf("removing the policies: %v", err)
	}
}
