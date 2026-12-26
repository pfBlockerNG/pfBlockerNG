package settings

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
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

// #5907: a GeoIP feed stored on hold loads as enabled, a feed of any other format stays on hold, and the API refuses the hold.
func TestAGeoIPFeedOnHoldLoadsAsEnabled(t *testing.T) {
	groups := `{"groups":[{"name":"G","entries":[{"header":"NL","format":"geoip","state":"hold","url":"NL"},` +
		`{"header":"T","format":"auto","state":"hold","url":"https://lists.example/t"},{"header":"US","format":"geoip","state":"disabled","url":"US"}]}]}`
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6"} {
		st, err := Open(writeStore(t, `{"format":1,"revision":3,"projections":{"`+id+`":{"values":`+groups+`}}}`), Production())
		if err != nil {
			t.Fatalf("%s: Open of a store holding a GeoIP feed on hold: %v", id, err)
		}
		var states []any
		for _, f := range items(items(projection(t, get(t, st), id).Value, "groups")[0], "entries") {
			states = append(states, f["state"])
		}
		if got := jsonOf(t, states); got != `["enabled","hold","disabled"]` {
			t.Errorf("%s: states %s, want the GeoIP feed enabled and the others as stored", id, got)
		}
		change := changes(t, `{"`+id+`":`+groups+`}`)
		_, saved := st.Save(t.Context(), change)
		for call, err := range map[string]error{"Save": saved, "Validate": st.Validate(change)} {
			var refused *ValidationError
			if !errors.As(err, &refused) || len(refused.Fields) != 1 || refused.Fields[0].Code != "geoip_hold" ||
				refused.Fields[0].Field != id+".groups[0].entries[0].state" {
				t.Errorf("%s: %s of a GeoIP feed on hold = %v, want geoip_hold at its state", id, call, err)
			}
		}
	}
}

// Scenario: GIVEN a GeoIP feed stored on hold that also names a feed of the feeds catalog (issues #5692, #5907)
// WHEN the settings are read as an Update runs them THEN the feed is enabled, and still a GeoIP feed with its own source.
func TestAStoredHoldOfAGeoIPFeedEndsWithACatalogFeedToo(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":3,"projections":{"feeds/ipv4":{"values":{"groups":[{"name":"G","entries":[`+
		`{"header":"NL","format":"geoip","state":"hold","url":"NL Netherlands","catalogFeed":"plain","catalogSource":true}]}]}}}}`)
	st := open(t, dir)
	st.UseCatalog(feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{"ipv4": {"plain": {URL: "https://new.example/list"}}}})
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	feed := values["groups"].([]any)[0].(map[string]any)["entries"].([]any)[0].(map[string]any)
	if feed["state"] != "enabled" || feed["format"] != "geoip" || feed["url"] != "NL Netherlands" {
		t.Errorf("the feed reads %v", feed)
	}
}
