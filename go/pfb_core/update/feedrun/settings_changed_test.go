package feedrun

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Issue #5909: which lists were made with other settings than those of now.

// WHEN the list of a feed is empty because its AS has no prefix of the family THEN it counts as changed only once a setting has changed.
func TestAListWithNoPrefixOfTheFamilyIsNoChangedSetting(t *testing.T) {
	stage := testStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,V6Only\n")
	feed := feedset.List{Kind: "ipv4", Stem: "asn-AS64500", Name: "V6Only", Origin: feedset.ASN, Ref: "AS64500"}
	if got := runs(stage, feed, "none"); got.Outcome != "changed" {
		t.Fatalf("the first run = %+v, want changed", got)
	}
	if stage.SettingsChanged(&feed) {
		t.Error("the same settings: expected no change")
	}
	stage.ReservedFilter = true
	if !stage.SettingsChanged(&feed) {
		t.Error("ReservedFilter: expected a change")
	}
}

// WHEN the ICANN TLDs cannot be loaded THEN no DNSBL list counts as made with other settings, on Hold neither, as a parse would leave the
// Adblock hostnames out; WHEN another set of them is loaded THEN it does.
func TestADNSBLListIsNotParsedAgainWithoutTheICANNTLDs(t *testing.T) {
	stage := testStage(t)
	stage.ICANN = icannOf(t, "com")
	feed := testFeed("dnsbl", "hold", "auto", "")
	list := filepath.Join(stage.Dirs["ipv4"], "feed.parsed.ndjson")
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], "feed.orig"), "||ads.com^\n")
	if got := runs(stage, feed, "parse"); got.Outcome == "failed" {
		t.Fatalf("the parse = %+v", got)
	}
	made := readFile(t, list)
	for _, missing := range []*feedparse.ICANNTLDs{nil, icannOf(t)} {
		stage.ICANN = missing
		if got := runs(stage, feed, "saved"); stage.SettingsChanged(&feed) || got.Outcome != "unchanged" || readFile(t, list) != made {
			t.Errorf("without the TLDs: changed %v, the run = %+v", stage.SettingsChanged(&feed), got)
		}
	}
	if stage.ICANN = icannOf(t, "com", "org"); !stage.SettingsChanged(&feed) {
		t.Error("with other TLDs: expected a change")
	}
}

// WHEN a post-script ran for a DNSBL feed, and the script is edited or selected no more THEN its list does not count as made with other
// settings (issue #6095); WHEN a setting changes THEN it does.
func TestADNSBLListIsNoOtherForItsPostScript(t *testing.T) {
	stage := testStage(t)
	stage.ICANN = icannOf(t, "com")
	stage.ScriptDirs = []string{t.TempDir()}
	script := filepath.Join(stage.ScriptDirs[0], "dnsbl_post_own.sh")
	write := func(text string) {
		writeFile(t, script, text)
		if err := os.Chmod(script, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("#!/bin/sh\nexit 0\n")
	feed := testFeed("dnsbl", "enabled", "auto", "")
	feed.PostScript = "dnsbl_post_own.sh"
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], "feed.orig"), "ads.com\n")
	if got := runs(stage, feed, "parse"); got.Outcome == "failed" || got.PostScriptFailed || stage.SettingsChanged(&feed) {
		t.Fatalf("the parse = %+v, changed %v", got, stage.SettingsChanged(&feed))
	}
	write("#!/bin/sh\ntrue\n")
	if stage.SettingsChanged(&feed) {
		t.Error("the edited script: expected no change")
	}
	if feed.PostScript = ""; stage.SettingsChanged(&feed) {
		t.Error("no script any more: expected no change")
	}
	if stage.ReservedFilter = !stage.ReservedFilter; !stage.SettingsChanged(&feed) {
		t.Error("ReservedFilter: expected a change")
	}
}

// Scenario: the source of a feed on Hold changes, and then a setting (issue #6095)
// WHEN the feed runs after the first THEN its list stays, and a forced download that fails does not change that;
// WHEN it runs after the second THEN its saved download is parsed with the setting.
func TestAHeldDownloadOfAnotherSourceIsParsedForAChangedSetting(t *testing.T) {
	stage := testStage(t)
	feed := testFeed("ipv4", "hold", "auto", "https://127.0.0.1:1/list")
	list := filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip")
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], "feed_v4.orig"), "5.0.0.0/8\n10.1.2.3\n")
	identity, ok := stage.sourceIdentity(&feed)
	if !ok {
		t.Fatal("the feed has no source")
	}
	writeFile(t, filepath.Join(stage.Dirs["ipv4"], "feed_v4"+sourceRecord), identity)
	if got := runs(stage, feed, "parse"); got.Outcome == "failed" {
		t.Fatalf("the parse = %+v", got)
	}
	made := readFile(t, list)
	feed.Source = "https://127.0.0.1:1/moved"
	for _, change := range []Job{{}, {Ask: Anew}, {}} {
		got := stage.Run(t.Context(), &feed, change)
		if (got.Outcome == "failed") != (change.Ask == Anew) || readFile(t, list) != made {
			t.Errorf("%+v = %+v, list %q, want %q", change, got, readFile(t, list), made)
		}
	}
	stage.ReservedFilter = true
	if got := runs(stage, feed, "saved"); got.Outcome != "reparsed" || readFile(t, list) == made {
		t.Errorf("the changed setting = %+v, list %q", got, readFile(t, list))
	}
}

// GIVEN a download that was made without the certificate check, or over old TLS WHEN that setting is switched off (issue #6582) THEN it is a copy of
// another source, whose validators do not stand for the next answer. Without the check, old TLS makes no difference. What came on Flex, which had both, stays that of the same source.
func TestADownloadMadeWithAWeakTLSSettingIsOfAnotherSourceWithoutIt(t *testing.T) {
	stage := testStage(t)
	source := func(state string, skip, old bool) string {
		feed := testFeed("ipv4", state, "auto", "https://feed.example/list")
		feed.SkipCertificateCheck, feed.AllowOldTLS = skip, old
		id, _ := stage.sourceIdentity(&feed)
		return id
	}
	flex := sha256.Sum256([]byte("https://feed.example/list\x00\x00false\x00flex")) // as the version before recorded it
	none, skip, old, both := source("enabled", false, false), source("enabled", true, false), source("enabled", false, true), source("enabled", true, true)
	if skip != hex.EncodeToString(flex[:]) || both != skip {
		t.Errorf("without the check %s, with both settings %s, want the digest of Flex, %x", skip, both, flex)
	}
	if none == skip || none == old || old == skip || source("hold", false, false) != none {
		t.Errorf("none %s, without the check %s, old TLS %s, hold %s; want the first three to differ and hold as none", none, skip, old, source("hold", false, false))
	}
}
