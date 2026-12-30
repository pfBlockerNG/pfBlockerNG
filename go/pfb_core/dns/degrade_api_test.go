package dns

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// issue #3848: what the gateway's tests need of the API the change adds: the decider's list of what it lost (Degraded).

// The test deciders lose nothing.
func (echoFrontend) Degraded() []decider.DegradedPart   { return nil }
func (*drainFrontend) Degraded() []decider.DegradedPart { return nil }
func (*heldFrontend) Degraded() []decider.DegradedPart  { return nil }

// lossyFrontend is a decider that echoes every query and reports what a test says it lost.
type lossyFrontend struct {
	echoFrontend
	lost []decider.DegradedPart
}

func (f lossyFrontend) Degraded() []decider.DegradedPart { return f.lost }

// S3: the gateway's parts and the decider's are one list, in contract order, each part once. The decider's own rows come in any
// order here, with a part twice: its first reason is the one listed.
func TestSeveralLostPartsAreListedInContractOrderEachOnce(t *testing.T) {
	absentPEM := t.TempDir() + "/absent.pem"
	fe := lossyFrontend{lost: []decider.DegradedPart{
		{Part: "statistics", Reason: "first stats"}, {Part: "dnsbl", Reason: "the decider's dnsbl"},
		{Part: "dnsbl_settings", Reason: "settings"}, {Part: "statistics", Reason: "second stats"},
	}}
	srv, _ := startHealthy(t, func(decider.Options) (frontend, error) { return fe, nil }, func(c *config) {
		c.dnsName, c.ddr, c.dotListen, c.binder = "fw..lan", true, []string{"127.0.0.1"}, cfgBinder{pem: absentPEM}
	})
	rows := requireLost(t, srv, "everything lost", map[string]string{"dnsbl": "the decider's dnsbl", "dnsbl_settings": "settings", "statistics": "first stats"},
		"dnsbl", "dnsbl_settings", "dns_name", "ddr", "tls_certificate", "statistics")
	for _, row := range rows {
		if row.Part == "statistics" && row.Reason != "first stats" {
			t.Errorf("row %+v: want the decider's first row for statistics", row)
		}
	}
}

// S2: a reason is one line with no control characters and at most 300 bytes, cut where a character ends: a consumer rejects the
// whole status for one bad reason.
func TestAReasonLosesItsControlCharactersAndIsCutAtThreeHundredBytes(t *testing.T) {
	open := func(decider.Options) (frontend, error) {
		return lossyFrontend{lost: []decider.DegradedPart{
			{Part: "dnsbl", Reason: strings.Repeat("a", 299) + "é" + "tail"}, // the é would end at byte 301
			{Part: "dnsbl_settings", Reason: "bad\x00reason\nwith\x1b\x7f\u0085control\xff"},
			{Part: "statistics", Reason: strings.Repeat("x", 400)},
		}}, nil
	}
	srv, _ := startHealthy(t, open, nil)
	rows, _ := statusLost(t, srv)
	want := []lostRow{
		{"dnsbl", strings.Repeat("a", 299)},
		{"dnsbl_settings", "badreasonwithcontrol"},
		{"statistics", strings.Repeat("x", 300)},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows %+v, want %+v", rows, want)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
}

// S2b: a reason with nothing printable left is still a reason: the status names the part with "no reason given", since the
// consumer rejects an empty one and so the whole status.
func TestAReasonWithNothingPrintableLeftIsNoReasonGiven(t *testing.T) {
	cases := map[string]string{
		"nul":          "\x00",
		"newlines":     "\n\r\t",
		"zero-width":   "\u200b\u2060",
		"invalid utf8": "\xff\xfe",
		"printable":    "disk full",
	}
	want := map[string]string{
		"nul":          "no reason given",
		"newlines":     "no reason given",
		"zero-width":   "no reason given",
		"invalid utf8": "no reason given",
		"printable":    "disk full",
	}
	for name, in := range cases {
		if got := degradedReason(in); got != want[name] {
			t.Errorf("%s: degradedReason(%q) = %q, want %q", name, in, got, want[name])
		}
	}
}
