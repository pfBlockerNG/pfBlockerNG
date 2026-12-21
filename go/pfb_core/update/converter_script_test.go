package update

import (
	"maps"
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

// GIVEN feeds that were published
// WHEN a server answers with a document that needs a script THEN the open failure says which kind it is by a code of its own,
// which a reader in another language needs, beside its English text.
func TestTheConverterScriptFailureSaysWhatTheDownloadIs(t *testing.T) {
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	for i, tc := range []struct{ kind, words, text string }{
		{"html", "a web page", "<html>\n<body>\n93.184.218.1\n</body>\n</html>\n"},
		{"xml", "an XML document", "<?xml version=\"1.0\"?>\n<list>\n93.184.218.1\n</list>\n"},
		{"json", "a JSON document", "{\"prefixes\": [\n\"93.184.218.1\"\n]}\n"},
	} {
		touch(t, filepath.Join(fx.src, "A.txt"), tc.text)
		must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, int64(1000*(i+1)), false)
		failures, err := ReadFailures(fx.state)
		if err != nil || len(failures) != 1 || failures[0].Code != "converter_script_needed" ||
			!maps.Equal(failures[0].Params, map[string]any{"kind": tc.kind}) || !strings.Contains(failures[0].Message, "is "+tc.words+",") {
			t.Errorf("%s: the failures = %+v, %v: want one with the param kind and the text %q", tc.kind, failures, err, tc.words)
		}
	}
}
