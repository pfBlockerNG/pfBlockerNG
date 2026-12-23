package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #5555: a Blacklist category selected after its provider's download was built is built by the next apply Update, as
// a feed whose list was never published is; a selected category the provider's download does not hold fails nothing and
// starts nothing.

// Scenario: a category selected later is built by the apply Update
//
//	Given UT1 with ads and porn-x built and its marker consumed, then games, whose file the provider's folder holds, and
//	absent, whose file it does not hold, selected
//	When an apply Update runs, then a second one and a scheduled Update
//	Then the first builds games and reports nothing for absent; the others build nothing again and report nothing new
func TestACategorySelectedLaterIsBuiltByTheApplyUpdate(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{
		map[string]any{"id": "UT1", "title": "UT1", "selected": true, "categories": "ads,porn-x"}}}
	fx.reply(t)
	dir := filepath.Join(fx.db, "UT1")
	mkdirs(t, dir)
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\n")
	touch(t, filepath.Join(dir, "UT1_porn_x"), "porn.example\n")
	touch(t, filepath.Join(dir, "UT1_games"), "games.example\n")
	touch(t, filepath.Join(dir, "UT1.update"), "")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	fx.settings["schedule"]["categoryProviders"].([]any)[0].(map[string]any)["categories"] = "ads,porn-x,games,absent"
	fx.reply(t)
	failed := func() []string {
		failures, err := ReadFailures(fx.state)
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
	if got := failed(); len(got) != 0 {
		t.Errorf("after the apply Update: failures %q, want none: a category the download lacks is left alone", got)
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
	if got := failed(); len(got) != 0 {
		t.Errorf("after a second apply and a scheduled Update: failures %q, want none", got)
	}
	if _, err := os.Stat(filepath.Join(fx.db, "dnsbl", "UT1_absent.fail")); err == nil {
		t.Error("UT1_absent has a fail marker, which would start a retry each quarter hour")
	}
}
