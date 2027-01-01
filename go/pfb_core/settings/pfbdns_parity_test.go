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

// The parity fixture of the pfbdns projection (#4303): tests/core/fixtures/settings_pfbdns_parity.json, which
// tests/php/CoreSettingsPfbDnsProjectionParityTest.php passes too. A case's `pfbdns` (over the fixture's defaults) is what the
// adapter reads from config.xml; Core accepts it and reads it back as it is. A refused row is a value Core refuses to read, naming
// `field`.
type pfbDNSProjectionFixture struct {
	Schema     int            `json:"schema"`
	Projection string         `json:"projection"`
	Defaults   map[string]any `json:"defaults"`
	Cases      []struct {
		ID          string          `json:"id"`
		Description string          `json:"description"`
		Config      json.RawMessage `json:"config"`
		PfbDNS      map[string]any  `json:"pfbdns"`
	} `json:"cases"`
	Refused []struct {
		ID          string         `json:"id"`
		Description string         `json:"description"`
		PfbDNS      map[string]any `json:"pfbdns"`
		Field       string         `json:"field"`
	} `json:"refused"`
}

func loadPfbDNSProjectionFixture(t *testing.T) pfbDNSProjectionFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_pfbdns_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc pfbDNSProjectionFixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || doc.Projection != "pfbdns" || len(doc.Defaults) == 0 || len(doc.Cases) == 0 || len(doc.Refused) == 0 {
		t.Fatalf("fixture schema %d, projection %q, %d defaults, %d cases, %d refused", doc.Schema, doc.Projection, len(doc.Defaults), len(doc.Cases), len(doc.Refused))
	}
	return doc
}

func (d pfbDNSProjectionFixture) over(over map[string]any) map[string]any {
	values := maps.Clone(d.Defaults)
	maps.Copy(values, over)
	return values
}

func TestThePfbDNSProjectionIsPublishedReadOnlyWithTheFixturesDefaults(t *testing.T) {
	var p Projection
	for _, q := range Production().Projections {
		if q.ID == "pfbdns" {
			p = q
		}
	}
	if !p.ReadOnly {
		t.Fatal("settings/pfbdns is missing or not read-only")
	}
	have := map[string]any{}
	for _, f := range p.Fields {
		have[f.Name] = f.Default
	}
	if want := loadPfbDNSProjectionFixture(t).Defaults; jsonOf(t, have) != jsonOf(t, want) {
		t.Errorf("the schema's defaults\n %s\n the fixture's defaults\n %s", jsonOf(t, have), jsonOf(t, want))
	}
}

func TestThePfbDNSProjectionAcceptsAndReadsBackWhatTheAdapterReadsOnEveryFixtureCase(t *testing.T) {
	doc := loadPfbDNSProjectionFixture(t)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			want := doc.over(c.PfbDNS)
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"pfbdns": want}), Production())
			if err != nil {
				t.Fatalf("%s\nCore refuses what the adapter reads: %v", c.Description, err)
			}
			got, err := st.GetClear("pfbdns")
			if err != nil {
				t.Fatal(err)
			}
			if jsonOf(t, got) != jsonOf(t, want) {
				t.Errorf("%s\nread  %s\nwant  %s", c.Description, jsonOf(t, got), jsonOf(t, want))
			}
		})
	}
}

func TestThePfbDNSProjectionRefusesTheFixturesHostileInputNamingTheField(t *testing.T) {
	doc := loadPfbDNSProjectionFixture(t)
	for _, c := range doc.Refused {
		t.Run(c.ID, func(t *testing.T) {
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"pfbdns": doc.over(c.PfbDNS)}), Production())
			if err == nil {
				t.Fatalf("%s\nCore read %s without a refusal", c.Description, jsonOf(t, c.PfbDNS))
			}
			if st != nil || !strings.Contains(err.Error(), "pfbdns."+c.Field+":") {
				t.Errorf("%s\nLoad = %v, %v, want no store and an error naming pfbdns.%s", c.Description, st, err, c.Field)
			}
		})
	}
}

func TestThePfbDNSProjectionAcceptsODoHFromAPlatform(t *testing.T) {
	want := loadPfbDNSProjectionFixture(t).over(map[string]any{"transport": "odoh"})
	st, err := Load(newRefreshBackend(1, map[string]map[string]any{"pfbdns": want}), Production())
	if err != nil {
		t.Fatalf("the ODoH System transport was refused: %v", err)
	}
	got, err := st.GetClear("pfbdns")
	if err != nil || got["transport"] != "odoh" {
		t.Errorf("the transport read back as %v (%v), want odoh", got["transport"], err)
	}
}
