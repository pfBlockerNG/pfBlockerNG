package settings

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The parity fixture of the credential sets and of the feed fields that use one (issue #4983):
// tests/core/fixtures/settings_credentials_parity.json, which tests/php/CoreSettingsCredentialsParityTest.php holds the
// settings adapter to. Core takes every set and feed the adapter answers, and both give a feed the same verdict.
func TestTheCredentialSetsMatchTheAdapterOnEveryFixtureCase(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_credentials_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema int `json:"schema"`
		Sets   []struct {
			ID          string          `json:"id"`
			Description string          `json:"description"`
			Stored      json.RawMessage `json:"stored"`
			Native      []any           `json:"native"`
		} `json:"sets"`
		Rows []struct {
			ID     string          `json:"id"`
			Stored json.RawMessage `json:"stored"`
			Native map[string]any  `json:"native"`
		} `json:"rows"`
		Feeds []struct {
			ID    string         `json:"id"`
			Valid bool           `json:"valid"`
			Feed  map[string]any `json:"feed"`
		} `json:"feeds"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || len(doc.Sets) == 0 || len(doc.Rows) == 0 || len(doc.Feeds) == 0 {
		t.Fatalf("fixture schema %d with %d sets, %d rows and %d feeds", doc.Schema, len(doc.Sets), len(doc.Rows), len(doc.Feeds))
	}
	for _, c := range doc.Sets {
		t.Run("sets/"+c.ID, func(t *testing.T) {
			st, err := Load(newRefreshBackend(1, map[string]map[string]any{"credentials": {"sets": c.Native}}), Production())
			if err != nil {
				t.Fatal(err)
			}
			got, err := st.GetClear("credentials")
			if err != nil {
				t.Fatal(err)
			}
			if have, want := jsonOf(t, got), jsonOf(t, map[string]any{"sets": c.Native}); have != want {
				t.Errorf("read %s, want %s", have, want)
			}
		})
	}
	save := func(t *testing.T, feed map[string]any, on bool) (*Store, error) {
		st, _ := initialized(t)
		value := map[string]any{"feeds": []any{feed},
			"groups": []any{map[string]any{"name": "G", "entries": []any{map[string]any{"ref": feed["id"], "enabled": on}}}}}
		_, err := st.Save(t.Context(), changes(t, jsonOf(t, map[string]any{"feeds/ipv4": value})))
		return st, err
	}
	for _, c := range doc.Rows {
		if c.Native == nil {
			continue // the adapter leaves the row out: nothing reaches Core
		}
		t.Run("rows/"+c.ID, func(t *testing.T) {
			st, err := save(t, c.Native, true)
			if err != nil {
				t.Fatal(err)
			}
			got, err := st.GetClear("feeds/ipv4")
			if err != nil {
				t.Fatal(err)
			}
			feed := items(got, "feeds")[0]
			if have, want := jsonOf(t, feed), jsonOf(t, c.Native); have != want {
				t.Errorf("read %s, want %s", have, want)
			}
		})
	}
	for _, c := range doc.Feeds {
		t.Run("feeds/"+c.ID, func(t *testing.T) {
			for _, on := range []bool{true, false} {
				if _, err := save(t, c.Feed, on); (err == nil) != c.Valid {
					t.Errorf("a feed whose group has it on (%v): accepted %v (%v), want %v", on, err == nil, err, c.Valid)
				}
			}
		})
	}
}

// A read shows each value of a set as its presence only, and the API cannot write a set: the Outpost owns them.
func TestACredentialSetsValuesAreNeverReadAndTheAPICannotWriteThem(t *testing.T) {
	st, err := Load(newRefreshBackend(1, map[string]map[string]any{"credentials": {"sets": []any{map[string]any{"id": "s", "values": []any{
		map[string]any{"name": "key", "value": "s3cret"}, map[string]any{"name": "other", "value": ""}}}}}}), Production())
	if err != nil {
		t.Fatal(err)
	}
	read := jsonOf(t, get(t, st))
	if strings.Contains(read, "s3cret") || !strings.Contains(read, `{"name":"key","value":{"present":true}}`) ||
		!strings.Contains(read, `{"name":"other","value":{"present":false}}`) {
		t.Errorf("a read does not show the values as their presence only: %s", read)
	}
	if _, err := st.Save(t.Context(), changes(t, `{"credentials": {"sets": []}}`)); err == nil {
		t.Error("the API wrote the credential sets")
	}
}
