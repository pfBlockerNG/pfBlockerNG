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

// The parity fixture of the crowdsec projection (#4303 slice C): tests/core/fixtures/settings_crowdsec_parity.json, which
// tests/php/CoreSettingsCrowdsecProjectionParityTest.php passes too. A case's `crowdsec` (over the fixture's defaults) is what the
// adapter reads from config.xml; Core accepts it and reads it back as it is. A refused row is a value Core refuses to read, naming
// `field`.
type crowdSecProjectionFixture struct {
	Schema     int            `json:"schema"`
	Projection string         `json:"projection"`
	Defaults   map[string]any `json:"defaults"`
	Cases      []struct {
		ID          string          `json:"id"`
		Description string          `json:"description"`
		IP          json.RawMessage `json:"ip"` // the IP page's, which PHP alone reads
		Config      json.RawMessage `json:"config"`
		CrowdSec    map[string]any  `json:"crowdsec"`
	} `json:"cases"`
	Refused []struct {
		ID          string         `json:"id"`
		Description string         `json:"description"`
		CrowdSec    map[string]any `json:"crowdsec"`
		Field       string         `json:"field"`
	} `json:"refused"`
}

func loadCrowdSecProjectionFixture(t *testing.T) crowdSecProjectionFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_crowdsec_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc crowdSecProjectionFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || doc.Projection != "crowdsec" || len(doc.Defaults) == 0 || len(doc.Cases) == 0 || len(doc.Refused) == 0 {
		t.Fatalf("fixture schema %d, projection %q, %d defaults, %d cases, %d refused", doc.Schema, doc.Projection, len(doc.Defaults), len(doc.Cases), len(doc.Refused))
	}
	return doc
}

func (d crowdSecProjectionFixture) over(over map[string]any) map[string]any {
	values := maps.Clone(d.Defaults)
	maps.Copy(values, over)
	return values
}

func TestTheCrowdSecProjectionIsPublishedReadOnlyWithTheFixturesDefaults(t *testing.T) {
	var p Projection
	for _, q := range Production().Projections {
		if q.ID == "crowdsec" {
			p = q
		}
	}
	if !p.ReadOnly {
		t.Fatal("settings/crowdsec is missing or not read-only")
	}
	have := map[string]any{}
	for _, f := range p.Fields {
		have[f.Name] = f.Default
	}
	if want := loadCrowdSecProjectionFixture(t).Defaults; jsonOf(t, have) != jsonOf(t, want) {
		t.Errorf("the schema's defaults\n %s\n the fixture's defaults\n %s", jsonOf(t, have), jsonOf(t, want))
	}
}

func TestTheCrowdSecProjectionAcceptsAndReadsBackWhatTheAdapterReadsOnEveryFixtureCase(t *testing.T) {
	doc := loadCrowdSecProjectionFixture(t)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			want := doc.over(c.CrowdSec)
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"crowdsec": want}), Production())
			if err != nil {
				t.Fatalf("%s\nCore refuses what the adapter reads: %v", c.Description, err)
			}
			got, err := st.GetClear("crowdsec")
			if err != nil {
				t.Fatal(err)
			}
			if jsonOf(t, got) != jsonOf(t, want) {
				t.Errorf("%s\nread  %s\nwant  %s", c.Description, jsonOf(t, got), jsonOf(t, want))
			}
		})
	}
}

func TestTheCrowdSecProjectionRefusesTheFixturesHostileInputNamingTheField(t *testing.T) {
	doc := loadCrowdSecProjectionFixture(t)
	for _, c := range doc.Refused {
		t.Run(c.ID, func(t *testing.T) {
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"crowdsec": doc.over(c.CrowdSec)}), Production())
			if err == nil {
				t.Fatalf("%s\nCore read %s without a refusal", c.Description, jsonOf(t, c.CrowdSec))
			}
			if st != nil || !strings.Contains(err.Error(), "crowdsec."+c.Field+":") {
				t.Errorf("%s\nLoad = %v, %v, want no store and an error naming crowdsec.%s", c.Description, st, err, c.Field)
			}
		})
	}
}
