package pfread

import (
	"errors"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Scenario (#5138): on a pfSense box, as root, the reader reads the same rules of each kind as pfctl lists in the main ruleset, and
// none of them has a field of its own that the reader does not know. The smoke test that sets up port forwards, reflection, 1:1 NAT, NPt,
// policy routing and floating rules runs it there, with PFB_LIVE_PF set; elsewhere it skips.
func TestTheLoadedRules(t *testing.T) {
	if os.Getenv("PFB_LIVE_PF") == "" {
		t.Skip("PFB_LIVE_PF is not set: this reads and changes the pf of the host")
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
		if want = listed(); maps.EqualFunc(before, want, slices.Equal) {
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

// Scenario (#5138): for each table that pf has loaded, and for one with a negated entry, the reader says of an address what
// pfctl's own test says of it.
func TestTheLoadedTables(t *testing.T) {
	if os.Getenv("PFB_LIVE_PF") == "" {
		t.Skip("PFB_LIVE_PF is not set: this reads and changes the pf of the host")
	}
	c, err := pfnl.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const own = "smoke5138_table"
	if exec.Command("pfctl", "-t", own, "-T", "show").Run() == nil {
		t.Fatalf("pf already has a table %s", own)
	}
	defer func() {
		if out, err := exec.Command("pfctl", "-t", own, "-T", "kill").CombinedOutput(); err != nil {
			t.Errorf("pfctl cannot remove the table: %v: %s", err, out)
		}
	}()
	if out, err := exec.Command("pfctl", "-t", own, "-T", "add", "192.0.2.0/24", "!192.0.2.7", "2001:db8::/32").CombinedOutput(); err != nil {
		t.Fatalf("pfctl cannot fill a table: %v: %s", err, out)
	}
	out, err := exec.Command("pfctl", "-sTables").Output()
	if err != nil {
		t.Fatal(err)
	}
	tables := strings.Fields(string(out))
	if !slices.Contains(tables, own) {
		t.Fatalf("pfctl does not list %s: %v", own, tables)
	}
	for _, table := range tables {
		for _, addr := range []string{"192.0.2.1", "192.0.2.7", "192.168.1.10", "2001:db8::1", "2001:4860::1"} {
			err := exec.Command("pfctl", "-t", table, "-T", "test", addr).Run()
			var exit *exec.ExitError
			if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 2) { // 2: it does not match
				t.Fatalf("pfctl cannot test %s in %s: %v", addr, table, err)
			}
			_, held, asked := c.InTable(table, netip.MustParseAddr(addr))
			if asked != nil || held != (err == nil) {
				t.Errorf("%s in %s: the reader says %v (%v), pfctl %v", addr, table, held, asked, err == nil)
			}
		}
	}
	if entry, held, err := c.InTable(own, netip.MustParseAddr("192.0.2.1")); err != nil || !held ||
		entry.IsValid() && entry.String() != "192.0.2.0/24" { // an older pf names no entry
		t.Errorf("192.0.2.1 is held by %v (%v, %v), want 192.0.2.0/24", entry, held, err)
	}
}
