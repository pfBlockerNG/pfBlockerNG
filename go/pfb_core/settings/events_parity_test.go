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

// The parity fixture of the events projection (#4724): tests/core/fixtures/settings_events_parity.json, which
// tests/php/CoreSettingsEventsParityTest.php passes too. A case's `events` (over the fixture's defaults) is what the
// adapter reads from config.xml; Core accepts it and reads it back as it is. A refused row is a value Core refuses to read, naming
// `field`.
type eventsFixture struct {
	Schema     int            `json:"schema"`
	Projection string         `json:"projection"`
	Defaults   map[string]any `json:"defaults"`
	Cases      []struct {
		ID          string          `json:"id"`
		Description string          `json:"description"`
		Config      json.RawMessage `json:"config"`
		Events      map[string]any  `json:"events"`
	} `json:"cases"`
	Refused []struct {
		ID          string         `json:"id"`
		Description string         `json:"description"`
		Events      map[string]any `json:"events"`
		Field       string         `json:"field"`
	} `json:"refused"`
}

func loadEventsFixture(t *testing.T) eventsFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_events_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc eventsFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || doc.Projection != "events" || len(doc.Defaults) == 0 || len(doc.Cases) == 0 || len(doc.Refused) == 0 {
		t.Fatalf("fixture schema %d, projection %q, %d defaults, %d cases, %d refused", doc.Schema, doc.Projection, len(doc.Defaults), len(doc.Cases), len(doc.Refused))
	}
	return doc
}

func (d eventsFixture) over(over map[string]any) map[string]any {
	values := maps.Clone(d.Defaults)
	maps.Copy(values, over)
	return values
}

func TestTheEventsProjectionIsPublishedReadOnlyWithTheFixturesDefaults(t *testing.T) {
	var p Projection
	for _, q := range Production().Projections {
		if q.ID == "events" {
			p = q
		}
	}
	if !p.ReadOnly {
		t.Fatal("settings/events is missing or not read-only")
	}
	have := map[string]any{}
	for _, f := range p.Fields {
		have[f.Name] = f.Default
	}
	if want := loadEventsFixture(t).Defaults; jsonOf(t, have) != jsonOf(t, want) {
		t.Errorf("the schema's defaults\n %s\n the fixture's defaults\n %s", jsonOf(t, have), jsonOf(t, want))
	}
}

func TestTheEventsProjectionAcceptsAndReadsBackWhatTheAdapterReadsOnEveryFixtureCase(t *testing.T) {
	doc := loadEventsFixture(t)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			want := doc.over(c.Events)
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"events": want}), Production())
			if err != nil {
				t.Fatalf("%s\nCore refuses what the adapter reads: %v", c.Description, err)
			}
			got, err := st.GetClear("events")
			if err != nil {
				t.Fatal(err)
			}
			if jsonOf(t, got) != jsonOf(t, want) {
				t.Errorf("%s\nread  %s\nwant  %s", c.Description, jsonOf(t, got), jsonOf(t, want))
			}
		})
	}
}

func TestTheEventsProjectionRefusesTheFixturesHostileInputNamingTheField(t *testing.T) {
	doc := loadEventsFixture(t)
	for _, c := range doc.Refused {
		t.Run(c.ID, func(t *testing.T) {
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"events": doc.over(c.Events)}), Production())
			if err == nil {
				t.Fatalf("%s\nCore read %s without a refusal", c.Description, jsonOf(t, c.Events))
			}
			if st != nil || !strings.Contains(err.Error(), "events."+c.Field+":") {
				t.Errorf("%s\nLoad = %v, %v, want no store and an error naming events.%s", c.Description, st, err, c.Field)
			}
		})
	}
}
