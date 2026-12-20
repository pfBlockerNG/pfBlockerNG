package update

import (
	"path/filepath"
	"strings"
	"testing"
)

// GIVEN feeds that were published, and settings that do not name requireConverterScripts (on)
// WHEN a server answers with a web page that names an address
// THEN the feed is an open failure whose text says that a script is needed, and its last list stays;
// WHEN the setting is turned off THEN the next Update takes the page, and turned on again it fails on the page it kept.
func TestTheConverterScriptSettingTakesEffectAtTheNextUpdate(t *testing.T) {
	const open = "feed/ipv4:A_v4 parse converter_script_needed "
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	update := func(at int64) {
		t.Helper()
		must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, at, false)
	}
	require := func(on bool) {
		fx.settings["ingest"]["requireConverterScripts"] = on
		fx.reply(t)
	}
	list := filepath.Join(fx.db, "original", "A_v4.parsed.ip")
	wantList := func(when, want string) {
		t.Helper()
		if got := readOr(t, list); got != want {
			t.Errorf("%s: the list = %q, want %q", when, got, want)
		}
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "<html>\n<body>\n93.184.218.1\n</body>\n</html>\n")
	update(1000)
	wantOpen(t, fx, "on, as no setting says otherwise", open+"1000")
	wantList("on", "93.184.216.1\n")
	failures, err := ReadFailures(fx.state)
	if err != nil || len(failures) != 1 || !strings.Contains(failures[0].Message, "a web page") || !strings.Contains(failures[0].Message, "script") {
		t.Errorf("the failures = %+v, %v: want one that names the web page and the script", failures, err)
	}
	require(false)
	update(2000)
	wantOpen(t, fx, "turned off")
	wantList("turned off", "93.184.218.1\n")
	require(true)
	update(3000)
	wantOpen(t, fx, "turned on again, on an unchanged page", open+"3000")
	wantList("turned on again", "93.184.218.1\n")
	require(false)
	update(4000)
	wantOpen(t, fx, "turned off again")
}
