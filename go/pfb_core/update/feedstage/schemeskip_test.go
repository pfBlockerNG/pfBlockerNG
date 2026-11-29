package feedstage

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// Scenario: ADR-22's once-per-feed strict-parsing summary (pfb_dnsbl_scheme_skip_warn()).
// GIVEN a DNSBL feed with two lines strict parsing keeps no domain from, and one it keeps
// WHEN the stage parses it in Strict mode THEN the main log gets one WARNING naming the feed and the count, and the
// error log none (the per-line detail is the DNSBL parse-error log's)
// WHEN the same feed is parsed in Lenient mode THEN nothing is skipped and no summary is written.
func TestStrictSkipsAreOneSummaryLineInTheMainLog(t *testing.T) {
	summary := "\n[ DNSBL ] feed: 2 line(s) skipped - strict parsing kept no domain from them (see DNSBL parse-error log)\n"
	for _, tc := range []struct {
		mode feedparse.ParseMode
		want int
	}{{feedparse.ParseStrict, 1}, {feedparse.ParseLenient, 0}} {
		t.Run(string(tc.mode), func(t *testing.T) {
			stage, _, source := localStage(t)
			var log, errs strings.Builder
			stage.Log, stage.Errors, stage.Config.ParseMode = &log, &errs, tc.mode
			feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
			writeFile(t, source, "kept.example.com\n123://bad.example.com\nhttp://path.example.com/a/b\n")
			if got := run(stage, feed, "none"); got.Disposition != "changed" {
				t.Fatalf("Run = %+v", got)
			}
			if got := strings.Count(log.String(), summary); got != tc.want {
				t.Errorf("the main log = %q, want the summary %q %d time(s)", log.String(), summary, tc.want)
			}
			if strings.Contains(errs.String(), "line(s) skipped") {
				t.Errorf("the error log = %q, want no summary there", errs.String())
			}
		})
	}
}
