package decider

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// A regex row retains its compiled program, which the pattern sizes. heavyRegexInner(i) is a served rule within the
// program bounds, 215 characters, whose three Unicode classes and literal tail retain about 240 KB once compiled, where the
// gate used to charge the row 276 bytes like a domain. heavyRegexRows is heavyRegexCount distinct ones, about 5.8 MB.
func heavyRegexInner(i int) string {
	return fmt.Sprintf(`^xn--[\pL\pN-]+\.(?:[\pL]{2,})\.%s%02d$`, strings.Repeat("a", 180), i)
}

const heavyRegexCount = 24

// heavyRegexRows is the heavyRegexCount heavy rules, each between prefix and suffix.
func heavyRegexRows(prefix, suffix string) []string {
	rows := make([]string, heavyRegexCount)
	for i := range rows {
		rows[i] = prefix + heavyRegexInner(i) + suffix
	}
	return rows
}

// regexGateRAM is 8 MiB above the headroom: room for hundreds of ordinary regex rows and thousands of domains, but not for
// the heavy regex rows.
const regexGateRAM = RELOAD_RAM_HEADROOM_BYTES + 8<<20

// regexGateSet is one feed of rows beside a domain.
func regexGateSet(rows ...string) dnsbl.Set {
	return dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "Rx", Group: "DNSBL_R", LogFlag: "1", Rows: append([]string{"ads.example"}, rows...)},
	}}
}

// writeWithRAM is WriteSnapshot of set with Core's default settings, on a box of ram bytes.
func writeWithRAM(t *testing.T, set dnsbl.Set, ram uint64) error {
	t.Helper()
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	snapshotTotalRAM = func() (uint64, bool) { return ram, true }
	dns, policy := coretest.Settings()
	_, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, dns, policy)
	return err
}

// Scenario: a feed's regex rows compile to programs far larger than a domain entry.
// Given a box with 8 MiB above the headroom, when the set holds block, allow or option-carrying regex rows whose programs
// retain megabytes, then the RAM gate declines the build, as it would for that many megabytes of domains.
func TestTheRAMGateChargesARegexRowItsCompiledSize(t *testing.T) {
	for name, rows := range map[string][]string{
		"block":        heavyRegexRows("/", "/"),
		"allow":        heavyRegexRows("@@/", "/"),
		"with options": heavyRegexRows("/", "/$important"),
	} {
		t.Run(name, func(t *testing.T) {
			err := writeWithRAM(t, regexGateSet(rows...), regexGateRAM)
			if err == nil || !strings.Contains(err.Error(), "RAM-constrained") {
				t.Errorf("WriteSnapshot of %d heavy %s regex rows on %d MiB = %v; want the RAM gate's refusal",
					len(rows), name, regexGateRAM>>20, err)
			}
		})
	}
}

// Ordinary regex rows stay cheap: a hundred typical host-name rules on the same box are built.
func TestTheRAMGateBuildsOrdinaryRegexRows(t *testing.T) {
	rows := make([]string, 100)
	for i := range rows {
		rows[i] = `/^(.+\.)?ad[sx]?[0-9]*\.tracker` + strings.Repeat("x", i%7) + `\.example$/`
	}
	if err := writeWithRAM(t, regexGateSet(rows...), regexGateRAM); err != nil {
		t.Errorf("WriteSnapshot of 100 ordinary regex rows on %d MiB = %v; want it built", regexGateRAM>>20, err)
	}
}
