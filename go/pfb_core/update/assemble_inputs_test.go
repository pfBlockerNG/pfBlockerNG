package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The loop's inputs that no projection carried before issue #4038: the retry cap (ingest.skipFeedLimit) with the failed
// downloads the Updater counts itself, the feed sanity switch (ingest.feedSanity) and the pending apply
// (platform.pendingApply).

// replyPending writes the adapter's answer from fx.settings and fx.token, with platform.pendingApply.
func (fx *loopFixture) replyPending(t *testing.T, pending bool) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"version": 1, "revision": 3, "settings": converted(t, fx.settings),
		"platform": map[string]any{"pendingToken": fx.token, "pendingApply": pending}})
	if err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.adapterDir, "reply"), string(b))
}

// GIVEN ingest.feedSanity on, then off
// WHEN the loop builds its stages
// THEN the fetcher every per-feed stage uses runs the ADR-49 sanity scan exactly when the switch is on.
func TestTheFeedSanitySwitchReachesTheFetcher(t *testing.T) {
	for _, on := range []bool{true, false} {
		fx := newLoopFixture(t)
		fx.settings["ingest"]["feedSanity"] = on
		fx.reply(t)
		u := fx.updater(t, manual())
		if err := u.snapshot(); err != nil {
			t.Fatal(err)
		}
		if err := u.workList(); err != nil {
			t.Fatal(err)
		}
		for kind, stage := range u.stages {
			if stage.Fetcher.Sanity != on {
				t.Errorf("feedSanity %v: the %s stage's fetcher has Sanity %v", on, kind, stage.Fetcher.Sanity)
			}
		}
	}
}

// GIVEN ingest.dnsblParseMode and the package's dnsbl_psl
// WHEN the loop builds its stages
// THEN the DNSBL stage parses with that mode and with the PSL's ICANN TLDs, which an Adblock feed's hostnames need (#4273).
func TestTheParseModeAndTheICANNTLDsReachTheDNSBLStage(t *testing.T) {
	for _, mode := range []string{"strict", "ports", "lenient"} {
		fx := newLoopFixture(t)
		fx.settings["ingest"]["dnsblParseMode"] = mode
		fx.reply(t)
		touch(t, filepath.Join(fx.share, "dnsbl_psl"), "// ===BEGIN ICANN DOMAINS===\ncom\n*.np\n// ===END ICANN DOMAINS===\n")
		u := fx.updater(t, manual())
		if err := u.snapshot(); err != nil {
			t.Fatal(err)
		}
		if err := u.workList(); err != nil {
			t.Fatal(err)
		}
		cfg := u.stages["dnsbl"].Config
		if string(cfg.ParseMode) != mode || cfg.ICANN.Len() != 2 {
			t.Errorf("dnsblParseMode %s: the DNSBL stage has mode %q and %d ICANN TLDs, want %s and 2", mode, cfg.ParseMode, cfg.ICANN.Len(), mode)
		}
	}
}

// GIVEN no readable dnsbl_psl
// WHEN the loop builds its stages
// THEN the DNSBL stage has no ICANN TLDs (an Adblock feed keeps no hostname) and the log says why, with the read error.
func TestAnUnreadablePSLIsLoggedWithItsError(t *testing.T) {
	fx := newLoopFixture(t)
	fx.reply(t)
	os.Remove(filepath.Join(fx.share, "dnsbl_psl"))
	u := fx.updater(t, manual())
	if err := u.snapshot(); err != nil {
		t.Fatal(err)
	}
	if err := u.workList(); err != nil {
		t.Fatal(err)
	}
	if got := u.stages["dnsbl"].Config.ICANN; got != nil {
		t.Errorf("the DNSBL stage has %s, want none", got)
	}
	if text := logText(t, fx.log); !strings.Contains(text, "[ dnsbl_psl ] unreadable (") || !strings.Contains(text, "no such file") {
		t.Errorf("log = %q, want the unreadable PSL and its error", text)
	}
}
