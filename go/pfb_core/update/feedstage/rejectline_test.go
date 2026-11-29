package feedstage

import (
	"strings"
	"testing"
)

// Scenario: a feed the download validation refuses writes ADR-48's reject line to the main log, as the PHP
// pfb_validate_log() did (owner decision, 2026-11-29), beside the Update's issue.
// GIVEN a local IP feed whose body is a NUL-byte blob no verdict allows
// WHEN the stage runs it THEN the run fails at the fetch with mime_not_allowed, and the main log and the error log each get
// one "pfb_validate: REJECT feed=<name> stage=mime reason=mime_not_allowed detected=<verdict>" line
// GIVEN the same feed with a source that is missing (a refusal that is no validation stage)
// WHEN the stage runs it THEN no reject line is written.
func TestValidationRefusalWritesTheRejectLine(t *testing.T) {
	const line = "\npfb_validate: REJECT feed=feed_v4 stage=mime reason=mime_not_allowed detected="
	stage, feed, source := localStage(t)
	var log, errs strings.Builder
	stage.Log, stage.Errors = &log, &errs
	writeFile(t, source, strings.Repeat("\x00\x01\x02\x03", 256))
	if got := run(stage, feed, "download"); got.Disposition != "failed" || got.Reason != "mime_not_allowed" {
		t.Fatalf("Run over a junk blob = %+v, want failed with mime_not_allowed", got)
	}
	if got := strings.Count(log.String(), line); got != 1 {
		t.Errorf("the main log = %q, want the reject line %q once, got %d", log.String(), line, got)
	}
	if got := strings.Count(errs.String(), line); got != 1 {
		t.Errorf("the error log = %q, want the reject line %q once, got %d", errs.String(), line, got)
	}

	missing, feed2, _ := localStage(t)
	log.Reset()
	missing.Log, missing.Errors = &log, &errs
	if got := run(missing, feed2, "download"); got.Disposition != "failed" {
		t.Fatalf("Run over a missing source = %+v, want failed", got)
	}
	if strings.Contains(log.String(), "pfb_validate: REJECT") {
		t.Errorf("the main log = %q, want no reject line for a refusal with no validation stage", log.String())
	}
}
