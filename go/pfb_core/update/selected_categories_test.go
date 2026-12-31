package update

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #5555: a Blacklist category selected after its provider's download was built is built by the next apply Update, as
// a feed whose list was never published is; a selected category the provider's download does not hold is a
// failure of its own (#6119) and starts nothing.

// Scenario: a category selected later is built by the apply Update
//
//	Given UT1 with ads and porn-x built then games, whose file the provider's folder holds, and
//	absent, whose file it does not hold, selected
//	When an apply Update runs, then a second one and a scheduled Update
//	Then the first builds games and reports absent alone; the others build nothing again and report nothing new
func TestACategorySelectedLaterIsBuiltByTheApplyUpdate(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{
		map[string]any{"id": "UT1", "title": "UT1", "selected": true, "categories": "ads,porn-x"}}}
	fx.reply(t)
	dir := filepath.Join(fx.db, "UT1")
	mkdirs(t, dir)
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\n")
	touch(t, filepath.Join(dir, "UT1_porn_x"), "porn.example\n")
	touch(t, filepath.Join(dir, "UT1_games"), "games.example\n")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	fx.settings["schedule"]["categoryProviders"].([]any)[0].(map[string]any)["categories"] = "ads,porn-x,games,absent"
	fx.reply(t)
	failed := func() []string {
		failures, err := fx.failures()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range failures {
			names = append(names, f.Feed)
		}
		return names
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	built := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_games").Generation
	if got := failed(); !slices.Equal(got, []string{"UT1_absent"}) {
		t.Errorf("after the apply Update: failures %q, want UT1_absent alone", got)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil && !errors.Is(err, ErrDeferred) {
		t.Fatal(err)
	}
	if g := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_games").Generation; g != built {
		t.Errorf("after a second apply and a scheduled Update: UT1_games at generation %d, want %d: nothing built again", g, built)
	}
	if got := failed(); !slices.Equal(got, []string{"UT1_absent"}) {
		t.Errorf("after a second apply and a scheduled Update: failures %q, want UT1_absent alone", got)
	}
	if fx.missing(t) {
		t.Error("the quarter hour tries UT1_absent again, want it left until its provider has new data")
	}
}
