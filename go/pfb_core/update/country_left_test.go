package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #6124: a country that left the GeoIP data keeps its last list and is reported, by the Update that uses the data. It asks for no further
// Update, and is built again once the data has it.
func TestACountryThatLeftTheDataKeepsItsList(t *testing.T) {
	fx := newLoopFixture(t)
	country, marker := filepath.Join(fx.geoip, "cc", "NL_v4.txt"), filepath.Join(fx.db, "geoip.update")
	mkdirs(t, filepath.Join(fx.geoip, "cc"))
	touch(t, filepath.Join(fx.geoip, "cc", ".geoip_isos"), "NL [ Netherlands ]")
	groups := fx.settings["feeds/ipv4"]
	groups["groups"] = append(groups["groups"].([]any), map[string]any{"name": "Geo", "action": "Deny_Inbound", "listClass": "deny", "updateFrequency": "01hour",
		"entries": []any{map[string]any{"header": "GeoNL", "state": "enabled", "kind": "country", "code": "NL"}}})
	fx.reply(t)
	touch(t, country, "93.184.219.0/24\n")
	must(t, fx, manual(), 500, false)
	set := func(when, want string) {
		t.Helper()
		if got := storeMembers(t, fx.storeOf(), "ip-set/Geo/ipv4"); len(got) != 1 || got[0] != want {
			t.Errorf("%s: the set = %q, want %s", when, got, want)
		}
	}
	set("before", "93.184.219.0/24")

	lose(t, country)
	touch(t, filepath.Join(fx.geoip, "cc", ".geoip_isos"), "DE [ Germany ]")
	touch(t, marker, "")
	quarter := Request{Trigger: "scheduled"}
	must(t, fx, quarter, 1000, false)
	set("after data without it", "93.184.219.0/24")
	if open := openAt(t, fx); len(open) != 1 || !strings.Contains(open[0], " country_not_in_data ") {
		t.Errorf("open failures = %q, want the country's", open)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("the marker of the used data: %v, want none", err)
	}
	if st, err := loadUpdaterState(fx.state); err != nil || len(st.PendingFeeds) != 0 {
		t.Errorf("pending %q, %v; want nothing that asks for another Update", st.PendingFeeds, err)
	}

	touch(t, country, "93.184.220.0/24\n")
	touch(t, marker, "")
	must(t, fx, quarter, 2000, false)
	set("once it is back", "93.184.220.0/24")
	wantOpen(t, fx, "once it is back")
}
