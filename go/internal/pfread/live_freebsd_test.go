package pfread

import (
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Scenario (#5138): on a pfSense box, as root, the reader reads the same rules of each kind as pfctl lists in the main ruleset, and
// none of them has a field that the reader does not know. The smoke test that sets up port forwards, reflection, 1:1 NAT, NPt,
// policy routing and floating rules runs it there; elsewhere it skips.
func TestTheLoadedRules(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("pf answers root alone")
	}
	c, err := pfnl.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	byWord := map[string]uint8{
		"pass": pfnl.Filter, "block": pfnl.Filter, "match": pfnl.Filter, "anchor": pfnl.Filter,
		"nat": pfnl.NAT, "nat-anchor": pfnl.NAT, "binat": pfnl.Binat, "binat-anchor": pfnl.Binat, "rdr": pfnl.RDR, "rdr-anchor": pfnl.RDR,
	}
	line := regexp.MustCompile(`(?m)^@(\d+) (?:no )?(\S+)`)
	listed := func() map[uint8][]uint32 {
		out := map[uint8][]uint32{}
		for _, show := range []string{"-sr", "-sn"} {
			text, err := exec.Command("pfctl", "-vv", show).Output()
			if err != nil {
				t.Fatalf("pfctl -vv %s: %v", show, err)
			}
			for _, m := range line.FindAllStringSubmatch(string(text), -1) {
				if m[2] == "scrub" || m[2] == "ether" {
					continue // kinds that the reader does not read
				}
				kind, ok := byWord[m[2]]
				if !ok {
					t.Fatalf("pfctl lists a rule of an unknown kind: %s", m[0])
				}
				nr, _ := strconv.ParseUint(m[1], 10, 32)
				out[kind] = append(out[kind], uint32(nr))
			}
		}
		return out
	}
	var l *Loaded
	var want map[uint8][]uint32
	for range 5 { // pfSense may load its rules again between the two reads
		before := listed()
		if l, err = Load(c); err != nil {
			t.Fatal(err)
		}
		if want = listed(); equal(before, want) {
			break
		}
	}
	total := 0
	for kind, name := range kinds {
		var got []uint32
		for _, r := range l.Rules[kind] {
			got = append(got, r.Nr)
			for _, f := range r.Others {
				if !limits[f] {
					t.Errorf("%s/%d has field %d, which the reader does not know", name, r.Nr, f)
				}
			}
		}
		if !slices.Equal(got, want[kind]) {
			t.Errorf("%s: read rules %v, pfctl lists %v", name, got, want[kind])
		}
		total += len(got)
		t.Logf("%s: %d rules", name, len(got))
	}
	if total == 0 {
		t.Error("pf has no rules loaded")
	}
}

func equal(a, b map[uint8][]uint32) bool {
	for _, kind := range []uint8{pfnl.Filter, pfnl.NAT, pfnl.Binat, pfnl.RDR} {
		if !slices.Equal(a[kind], b[kind]) {
			return false
		}
	}
	return true
}
