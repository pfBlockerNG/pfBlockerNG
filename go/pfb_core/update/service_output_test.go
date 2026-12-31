package update

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// loudUpdate runs, in the worker, an Update that has something to say in every log (#5010): a download that is refused, feeds with
// lines that do not parse, a list script and a hook that print, an Extras run that fails, and a feed with a token whose server sends it
// back. It returns what the worker wrote to Core's stderr, the transcript, and the files of the log folder. Values that differ between runs have a
// name in place.
func loudUpdate(t *testing.T, logDir bool) (stderr, transcript string, logs map[string]string) {
	t.Helper()
	fx := newLoopFixture(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "big"):
			w.Header().Set("Content-Length", strconv.Itoa(math.MaxInt64)) // past every ceiling: refused at once, without a retry
		case strings.Contains(r.URL.Path, "mirror"):
			user, password, _ := r.BasicAuth()
			fmt.Fprintf(w, "mirrored.example\nasked_ %s as %s; %s; %s; %s; set my_set of token; tag\n", r.RequestURI, r.URL.Path, r.Header.Get("X-Key"),
				r.Header.Get("Authorization"), user+" "+password)
		case strings.Contains(r.URL.Path, "echo"):
			user, password, _ := r.BasicAuth()
			fmt.Fprintf(w, "echoed.example\nkey_%s of %s; %s and %s; BLuser05; PROXYuser08\n", r.URL.Query().Get("key"), r.Header.Get("Authorization"),
				user, password)
		default:
			http.NotFound(w, r)
		}
	}))
	listener, err := net.Listen("tcp", "127.0.0.2:0") // 127.0.0.1 is the box itself, whose feeds are read as local ones
	if err != nil {
		t.Fatal(err)
	}
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	base := server.URL

	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n93.184.216.0/0\n<0>1.2.3.999\r\x1b\n")
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n<0>not_a domain\n")
	inherited := filepath.Join(fx.root, "inherited") // what the open descriptors of the script and of the hook are
	descriptors := `for fd in /proc/$$/fd/*; do readlink $fd; done >> ` + inherited + "\n"
	script(t, filepath.Join(fx.root, "ip_pre_loud.sh"), descriptors+`printf '<0>first\nupdate: second\nno end'`)
	script(t, filepath.Join(fx.hooks, "hook_post_loud.sh"), descriptors+`printf '<0>hooked\n'; exit 3`)
	feed := func(header, url, credentials string) map[string]any {
		return map[string]any{"header": header, "state": "enabled", "format": "auto", "url": url, "credentials": credentials}
	}
	withSet := func(header, url, user, password string) map[string]any {
		f := feed(header, url, "")
		f["credential"], f["basicUser"], f["basicPassword"] = "my_set", user, password
		f["headers"] = []any{map[string]any{"name": "X-Key", "value": "key-{tag}"}}
		return f
	}
	file := "file://" + filepath.Join(fx.src, "A.txt")
	group := func(name string, feeds ...any) map[string]any {
		return map[string]any{"name": name, "action": "Deny_Inbound", "listClass": "deny", "updateFrequency": "01hour", "feeds": feeds}
	}
	loud := feed("A", file, "")
	loud["preScript"] = "ip_pre_loud.sh"
	fx.settings["feeds/ipv4"] = map[string]any{"groups": []any{group("Abuse", loud),
		group("Remote", feed("Big", base+"/big/PATHsecret01/list", ""))}}
	fx.settings["feeds/dnsbl"] = map[string]any{"groups": []any{map[string]any{"name": "Ads", "action": "unbound", "updateFrequency": "01hour", "feeds": []any{
		feed("D", "file://"+filepath.Join(fx.src, "D.txt"), ""), feed("Echo_list1", base+"/echo?key=QUERYsecret04&list=Echo_list1", "FEEDuser02:FEEDsecret03"),
		feed("Pct", base+"/echo", "PCTuser13:PCT%secret14"), feed("Caret", base+"/echo", "CARETuser16:CARET^secret17 x"),
		feed("Enc", base+"/echo", "ENCuser18:ENC%40secret19"), feed("Token", base+"/echo", "TOKENuser20"),
		withSet("Set", base+"/mirror/{token}/list?a=b&k={token}", "user", "password"), withSet("SetUser", base+"/mirror", "user", "")}}}}
	fx.settings["credentials"] = map[string]any{"sets": []any{map[string]any{"id": "my_set", "values": []any{
		map[string]any{"name": "token", "value": "SETtoken 21/é"}, map[string]any{"name": "tag", "value": "t24"},
		map[string]any{"name": "user", "value": "SETuser22"}, map[string]any{"name": "password", "value": "SETsecret23"}}}}}
	fx.settings["hooks"] = map[string]any{"rows": []any{map[string]any{"id": "0", "when": "post", "script": "hook_post_loud.sh", "enabled": true}}}
	fx.settings["ingest"]["feedHostFilter"], fx.settings["ingest"]["proxyUser"] = false, "PROXYuser08"
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "lists", "title": "Lists",
		"feed": base + "/gone/lists.tar.gz", "username": "BLuser05", "password": "BLsecret06", "selected": true, "categories": "ads"}}}
	// a changed locale has the GeoIP conversion run, which a malformed name stops
	geoip := func(name, text string) { touch(t, filepath.Join(fx.geoip, name), text) }
	fx.settings["extras"] = map[string]any{"maxmindAccount": "123456", "maxmindKey": "MMkey07", "maxmindLocale": "en"}
	mkdirs(t, filepath.Join(fx.geoip, "cc"))
	geoiptest.Write(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), []any{"en"}, []geoiptest.Network{{Prefix: netip.MustParsePrefix("3.0.0.0/15"),
		Record: map[string]any{"continent": map[string]any{"code": "NA", "names": map[string]any{"en": "North\nAmerica"}},
			"country": map[string]any{"iso_code": "US", "geoname_id": 6252001, "names": map[string]any{"en": "United States"}}}}})
	geoip("cc/.geoip_isos", "US\n")
	geoip("cc/Top_Spammers_v4.info", "")
	geoip("cc/.geoip_locale", "fr\n")
	fx.reply(t)

	core, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	previous := os.Stderr
	os.Stderr = core
	defer func() { os.Stderr = previous }()
	cwd := t.TempDir()
	t.Chdir(cwd)
	c := fx.command()
	c.Loop.ScriptDirs = []string{fx.root}
	if c.Loop.LogDir = ""; logDir {
		c.Loop.LogDir, c.Loop.MainLog = fx.logs, filepath.Join(fx.logs, "pfblockerng.log")
	}
	if _, err := runCmd(t, c, Request{Trigger: "manual", Scope: "both", Force: "download", Extras: []string{"extra:bl"}}, fx.log); err != nil {
		t.Fatalf("the Update: %v\n%s", err, logText(t, fx.log))
	}
	if files, err := os.ReadDir(cwd); err != nil || len(files) != 0 {
		t.Errorf("the working directory holds %v (%v), want nothing", files, err)
	}
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Log("no /proc/self/fd to list the open descriptors")
	} else if open := readOr(t, inherited); !strings.Contains(open, "\n") || strings.Contains(open, core.Name()) {
		t.Errorf("a script or a hook inherits Core's output, or lists nothing: %q", open)
	}
	names, stamp := strings.NewReplacer(base, "BASE", fx.root, "ROOT"), regexp.MustCompile(`\d{4}-\d\d-\d\d \d\d:\d\d:\d\d`)
	named := func(text string) string { return stamp.ReplaceAllString(names.Replace(text), "TIME") }
	files, err := os.ReadDir(fx.logs)
	if err != nil {
		t.Fatal(err)
	}
	logs = map[string]string{}
	versions := filepath.Join(fx.geoip, "maxmind_ver") // no log: without a log folder it is a file beside the database it describes
	if logDir {
		versions = filepath.Join(fx.logs, "maxmind_ver")
	}
	if text := readOr(t, versions); !strings.HasPrefix(text, "MaxMind GeoLite2 Date/Time Stamp\nLast-Modified: ") {
		t.Errorf("%s = %q", versions, text)
	}
	for _, f := range files {
		if logDir && f.Name() == "maxmind_ver" {
			continue
		}
		logs[f.Name()] = named(readOr(t, filepath.Join(fx.logs, f.Name())))
	}
	return named(readOr(t, core.Name())), named(logText(t, fx.log)), logs
}

// The lines of the Update that go to one log each, as the log folder's files hold them.
const (
	loudReject = "\npfb_validate: REJECT feed=Big_v4 stage=size reason=download_too_large detected=BASE/big/PATHsecret01/list\n"
	loudParse  = "\n[!] Parse Errors [ A_v4 ]: 1\n"
	loudHook   = "[ pfB Hook ] post #0 exited non-zero [ 3 ]; continuing\n"
)

// With a log folder nothing changes (#5010): each file, whole, as Core wrote it before, and not a line in Core's output.
func TestAnUpdateWithALogFolderWritesItsFilesAsBefore(t *testing.T) {
	stderr, _, logs := loudUpdate(t, true)
	if stderr != "" {
		t.Errorf("Core's output: %q, want nothing", stderr)
	}
	want := map[string]string{
		"error.log": loudParse + loudReject + loudHook,
		"extras.log": "\nDownload Process Starting\n\nFailed to Download lists.tar.gz [ stage=fetch reason=404 Not Found detected= ]\n" +
			"Download Process Ended\n\n" +
			"\n  MaxMind locale changed (\"fr\" to \"en\"): converting the country lists again\nCountry code update Start\n" +
			" [ MAXMIND UPDATE FAIL, malformed name in GeoLite2-Country.mmdb, using previous Country code database ]\n",
		"ip_parsed_error.log": "TIME,A_v4,<0>1.2.3.999,<0>1.2.3.999,3\n",
		"dnsbl_parsed_error.log": "TIME,D,domain,<0>not_a domain,2\n" +
			"TIME,Echo_list1,of,key_QUERYsecret04 of Basic RkVFRHVzZXIwMjpGRUVEc2VjcmV0MDM=; FEEDuser02 and FEEDsecret03; BLuser05; PROXYuser08,2\n" +
			"TIME,Pct,of,key_ of Basic UENUdXNlcjEzOlBDVCVzZWNyZXQxNA==; PCTuser13 and PCT%secret14; BLuser05; PROXYuser08,2\n" +
			"TIME,Caret,of,key_ of Basic Q0FSRVR1c2VyMTY6Q0FSRVRec2VjcmV0MTcgeA==; CARETuser16 and CARET^secret17 x; BLuser05; PROXYuser08,2\n" +
			"TIME,Enc,of,key_ of Basic RU5DdXNlcjE4OkVOQ0BzZWNyZXQxOQ==; ENCuser18 and ENC@secret19; BLuser05; PROXYuser08,2\n" +
			"TIME,Token,of,key_ of Basic VE9LRU51c2VyMjA6; TOKENuser20 and ; BLuser05; PROXYuser08,2\n" +
			"TIME,Set,/mirror/SETtoken21%2F%C3%A9/list?a=b&k=SETtoken+21%2F%C3%A9,asked_ /mirror/SETtoken%2021%2F%C3%A9/list?a=b&k=SETtoken+21%2F%C3%A9 as /mirror/SETtoken 21/é/list; key-t24; " +
			"Basic U0VUdXNlcjIyOlNFVHNlY3JldDIz; SETuser22 SETsecret23; set my_set of token; tag,2\n" +
			"TIME,SetUser,/mirror,asked_ /mirror as /mirror; key-t24; Basic U0VUdXNlcjIyOg==; SETuser22 ; set my_set of token; tag,2\n",
		"pfblockerng.log": "Core Updater: settings revision 3\n" +
			"\n[ DNSBL ] Set: 1 line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)\n" +
			"\n[ DNSBL ] SetUser: 1 line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)\n<0>first\nupdate: second\nno endfeed A_v4: \n" +
			"  Feed /0 CIDR clamped to single host: 93.184.216.0/0\n" + loudParse + loudReject +
			"\n===[ FINAL Processing ]=====================================\n   [ Original IP count   ]  [ 2 ]\n   [ Final IP Count  ]  [ 2 ]\n" +
			"Database Sanity check [  PASSED  ]\n" +
			"\n====================[ IPv4/6 Last Updated List Summary ]==============\n" +
			"Feed    Last new content     Server Last-Modified\nBig_v4  none yet             -\nA_v4    TIME  -\n" +
			"\n====================[ DNSBL Last Updated List Summary ]==============\n" +
			"Feed        Last new content     Server Last-Modified\nLists_ads   none yet             -\nD           TIME  -\nEcho_list1  TIME  -\n" +
			"Pct         TIME  -\nCaret       TIME  -\nEnc         TIME  -\nToken       TIME  -\nSet         TIME  -\nSetUser     TIME  -\n" +
			"\n[ pfB Hook ] post #0 (hook_post_loud.sh, timeout 60s)\n<0>hooked\n" + loudHook,
	}
	for name, text := range want {
		if logs[name] != text {
			t.Errorf("%s:\n%q\nwant:\n%q", name, logs[name], text)
		}
		delete(logs, name)
	}
	if len(logs) != 0 {
		t.Errorf("files besides: %q", logs)
	}
}

// Without one, each line is in Core's output once, with the part of Core it is from, an error marked, no credential of a feed or a
// list provider, and no file is made. A URL shows as stored, with a key typed into it, but for the values a credential set fills
// in (#5492). The transcript has each failure of a feed once, where a log folder's has it twice.
func TestAnUpdateWithoutALogFolderWritesItsLinesToCoresOutput(t *testing.T) {
	stderr, transcript, logs := loudUpdate(t, false)
	want := `update: Core Updater: settings revision 3
extras: Download Process Starting
<3>extras: Failed to Download lists.tar.gz [ stage=fetch reason=404 Not Found detected= ]
extras: Download Process Ended
extras: MaxMind locale changed ("fr" to "en"): converting the country lists again
extras: Country code update Start
<3>extras: [ MAXMIND UPDATE FAIL, malformed name in GeoLite2-Country.mmdb, using previous Country code database ]
dnsbl_parse_error: TIME,D,domain,<0>not_a domain,2
dnsbl_parse_error: TIME,Echo_list1,[redacted],key_QUERYsecret04 of Basic [redacted]; [redacted] and [redacted]; [redacted]; [redacted],2
dnsbl_parse_error: TIME,Pct,[redacted],key_ of Basic [redacted]; [redacted] and [redacted]; [redacted]; [redacted],2
dnsbl_parse_error: TIME,Caret,[redacted],key_ of Basic [redacted]; [redacted] and [redacted]; [redacted]; [redacted],2
dnsbl_parse_error: TIME,Enc,[redacted],key_ of Basic [redacted]; [redacted] and [redacted]; [redacted]; [redacted],2
dnsbl_parse_error: TIME,Token,[redacted],key_ of Basic [redacted]; [redacted] and ; [redacted]; [redacted],2
dnsbl_parse_error: TIME,Set,[redacted],asked_ /mirror/[redacted]/list?a=b&k=[redacted] as /mirror/[redacted]/list; [redacted]; Basic [redacted]; [redacted] [redacted]; set my_set of token; tag,2
update: [ DNSBL ] Set: 1 line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)
dnsbl_parse_error: TIME,SetUser,[redacted],asked_ /mirror as /mirror; [redacted]; Basic [redacted]; [redacted] ; set my_set of token; tag,2
update: [ DNSBL ] SetUser: 1 line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)
script: <0>first
script: update: second
script: no end
update: feed A_v4:
update: Feed /0 CIDR clamped to single host: 93.184.216.0/0
ip_parse_error: TIME,A_v4,<0>1.2.3.999,<0>1.2.3.999,3
<3>update: [!] Parse Errors [ A_v4 ]: 1
<3>update: pfb_validate: REJECT feed=Big_v4 stage=size reason=download_too_large detected=BASE/big/PATHsecret01/list
update: ===[ FINAL Processing ]=====================================
update: [ Original IP count   ]  [ 2 ]
update: [ Final IP Count  ]  [ 2 ]
update: Database Sanity check [  PASSED  ]
update: ====================[ IPv4/6 Last Updated List Summary ]==============
update: Feed    Last new content     Server Last-Modified
update: Big_v4  none yet             -
update: A_v4    TIME  -
update: ====================[ DNSBL Last Updated List Summary ]==============
update: Feed        Last new content     Server Last-Modified
update: Lists_ads   none yet             -
update: D           TIME  -
update: Echo_list1  TIME  -
update: Pct         TIME  -
update: Caret       TIME  -
update: Enc         TIME  -
update: Token       TIME  -
update: Set         TIME  -
update: SetUser     TIME  -
update: [ pfB Hook ] post #0 (hook_post_loud.sh, timeout 60s)
script: <0>hooked
<3>update: [ pfB Hook ] post #0 exited non-zero [ 3 ]; continuing
`
	if stderr != want {
		t.Errorf("Core's output:\n%s\nwant:\n%s", stderr, want)
	}
	if len(logs) != 0 {
		t.Errorf("log files: %q, want none", logs)
	}
	for _, line := range []string{"<0>first\nupdate: second\nno end", loudReject, loudParse, "<0>hooked\n" + loudHook} {
		if !strings.Contains(transcript, line) {
			t.Errorf("the transcript lacks %q:\n%s", line, transcript)
		}
	}
}

// A record of the Update's times that cannot be written (#4974) is a failure of the Update's part, at its start and at its end, each
// one line: the first comes before the work list opens its logs, the second once the stages are over.
func TestARecordThatIsNotWrittenIsAFailureInCoresOutput(t *testing.T) {
	fx := newLoopFixture(t)
	mkdirs(t, filepath.Join(fx.state, updaterStateName)) // a folder in the state's place is neither read nor replaced
	core, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	previous := os.Stderr
	os.Stderr = core
	defer func() { os.Stderr = previous }()
	c := fx.command()
	c.Loop.LogDir, c.Loop.MainLog = "", ""
	_, err = runCmd(t, c, manual(), fx.log)
	var got []string
	for line := range strings.Lines(readOr(t, core.Name())) {
		if strings.Contains(line, "not recorded") {
			got = append(got, line)
		}
	}
	const want = "<3>update: Core Updater: the times and the open failures of the Update are not recorded: "
	if len(got) != 2 || !strings.HasPrefix(got[0], want) || !strings.HasPrefix(got[1], want) {
		t.Errorf("the Update (%v) wrote %q, want two lines that start with %q", err, got, want)
	}
}

// Scenario: the closing report gives a verdict only when the sanity check ran (issue #5129)
// GIVEN three IPv4 lists with an address each and Reputation on, which has the closing pass run with De-Duplication off too
// WHEN an Update runs
// THEN the report has the original count alone with De-Duplication off, and the final count and the verdict with it on.
func TestTheClosingReportHasAVerdictOnlyWhenTheCheckRan(t *testing.T) {
	t.Parallel()
	const head = "\n===[ FINAL Processing ]=====================================\n   [ Original IP count   ]  [ 3 ]\n"
	for dedup, want := range map[bool]string{false: head + "\n===", true: head + "   [ Final IP Count  ]  [ 3 ]\nDatabase Sanity check [  PASSED  ]\n\n==="} {
		t.Run(fmt.Sprintf("dedup %t", dedup), func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.settings["policy/ip"] = map[string]any{"dedup": dedup, "pMax": true, "pMaxLimit": int64(50)}
			fx.reply(t)
			if _, err := fx.run(t, manual()); err != nil {
				t.Fatalf("run = %v, want success", err)
			}
			if text := logText(t, fx.log); !strings.Contains(text, want) {
				t.Errorf("the transcript lacks the report %q:\n%s", want, text)
			}
		})
	}
}
