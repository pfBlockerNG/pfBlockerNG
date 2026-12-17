package settings

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The parity fixture of the spoa projection (#4454): tests/core/fixtures/settings_spoa_parity.json, which
// tests/php/CoreSettingsSpoaProjectionParityTest.php passes too. A case's `spoa` (over the fixture's defaults) is what the adapter
// reads from the IP page's settings; Core accepts it and reads it back as it is. A refused row is a value Core refuses, naming `field`.
type spoaProjectionFixture struct {
	Schema     int            `json:"schema"`
	Projection string         `json:"projection"`
	Defaults   map[string]any `json:"defaults"`
	Cases      []struct {
		ID          string          `json:"id"`
		Description string          `json:"description"`
		IP          json.RawMessage `json:"ip"` // the IP page's, which PHP alone reads
		SPOA        map[string]any  `json:"spoa"`
	} `json:"cases"`
	Refused []struct {
		ID          string         `json:"id"`
		Description string         `json:"description"`
		SPOA        map[string]any `json:"spoa"`
		Field       string         `json:"field"`
	} `json:"refused"`
}

func loadSPOAProjectionFixture(t *testing.T) spoaProjectionFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_spoa_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc spoaProjectionFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || doc.Projection != "spoa" || len(doc.Defaults) == 0 || len(doc.Cases) == 0 || len(doc.Refused) == 0 {
		t.Fatalf("fixture schema %d, projection %q, %d defaults, %d cases, %d refused", doc.Schema, doc.Projection, len(doc.Defaults), len(doc.Cases), len(doc.Refused))
	}
	return doc
}

func (d spoaProjectionFixture) over(over map[string]any) map[string]any {
	values := maps.Clone(d.Defaults)
	maps.Copy(values, over)
	return values
}

func TestTheSPOAProjectionIsPublishedReadOnlyWithTheFixturesDefaults(t *testing.T) {
	var p Projection
	for _, q := range Production().Projections {
		if q.ID == "spoa" {
			p = q
		}
	}
	if !p.ReadOnly {
		t.Fatal("settings/spoa is missing or not read-only")
	}
	have := map[string]any{}
	for _, f := range p.Fields {
		have[f.Name] = f.Default
	}
	if want := loadSPOAProjectionFixture(t).Defaults; jsonOf(t, have) != jsonOf(t, want) {
		t.Errorf("the schema's defaults\n %s\n the fixture's defaults\n %s", jsonOf(t, have), jsonOf(t, want))
	}
}

func TestTheSPOAProjectionAcceptsAndReadsBackWhatTheAdapterReadsOnEveryFixtureCase(t *testing.T) {
	doc := loadSPOAProjectionFixture(t)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			want := doc.over(c.SPOA)
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"spoa": want}), Production())
			if err != nil {
				t.Fatalf("%s\nCore refuses what the adapter reads: %v", c.Description, err)
			}
			got, err := st.GetClear("spoa")
			if err != nil {
				t.Fatal(err)
			}
			if jsonOf(t, got) != jsonOf(t, want) {
				t.Errorf("%s\nread  %s\nwant  %s", c.Description, jsonOf(t, got), jsonOf(t, want))
			}
		})
	}
}

func TestTheSPOAProjectionRefusesTheFixturesHostileInputNamingTheField(t *testing.T) {
	doc := loadSPOAProjectionFixture(t)
	for _, c := range doc.Refused {
		t.Run(c.ID, func(t *testing.T) {
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"spoa": doc.over(c.SPOA)}), Production())
			if err == nil {
				t.Fatalf("%s\nCore read %.80s without a refusal", c.Description, jsonOf(t, c.SPOA))
			}
			if st != nil || !strings.Contains(err.Error(), "spoa."+c.Field+":") {
				t.Errorf("%s\nLoad = %v, %.200v, want no store and an error naming spoa.%s", c.Description, st, err, c.Field)
			}
		})
	}
}
