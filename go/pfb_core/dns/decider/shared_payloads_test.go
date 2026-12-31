// Names with equal payloads share one, in the build and in the file (issue #6776): a payload costs several times what its name does.
package decider

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// builtAndLoaded is the snapshot of set as built, and as Core loads it from the file.
func builtAndLoaded(t *testing.T, set dnsbl.Set) map[string]*snapshot {
	t.Helper()
	dns, policy := coretest.Settings()
	settings, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	built, err := snapshotFromSet(set, settings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*snapshot{"built": built, "loaded": loaded}
}

// payloadSet is two feeds that list many names each, exact and wildcard, and one more with TOP1M, over a feed below it.
func payloadSet() dnsbl.Set {
	set := smallSet()
	plain := dnsbl.Feed{Name: "Plain", Group: "DNSBL_P", LogFlag: "1"}
	rules := dnsbl.Feed{Name: "Rules", Group: "DNSBL_R", LogFlag: "2"}
	top := dnsbl.Feed{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true}
	below := dnsbl.Feed{Name: "Below", Group: "DNSBL_B", LogFlag: "1"}
	for i := range 50 {
		plain.Rows = append(plain.Rows, fmt.Sprintf("p%d.example", i))
		rules.Rows = append(rules.Rows, fmt.Sprintf("||r%d.example^", i))
		top.Rows = append(top.Rows, fmt.Sprintf("||t%d.example^", i), fmt.Sprintf("x%d.example", i))
	}
	rules.Rows = append(rules.Rows, `/^p7\.example$/`) // folds into the name Plain lists
	below.Rows = append(below.Rows, "||t0.example^", "||t1.example^", "||t2.example^")
	set.Feeds = []dnsbl.Feed{plain, rules, top, below}
	return set
}

func TestNamesWithEqualPayloadsShareOne(t *testing.T) {
	for name, s := range builtAndLoaded(t, payloadSet()) {
		t.Run(name, func(t *testing.T) {
			payloads := map[*blockEntry]int{}
			for _, db := range []map[string]*blockEntry{s.dataDB, s.zoneDB} {
				for _, e := range db {
					payloads[e]++
				}
			}
			if len(s.dataDB) != 100 || len(s.zoneDB) != 100 {
				t.Fatalf("%d exact and %d wildcard names, want 100 and 100", len(s.dataDB), len(s.zoneDB))
			}
			// Plain, Plain with the regex mark, Rules, Top's exact names, Top's wildcards, and those of them that Below lists too.
			if len(payloads) != 6 {
				t.Errorf("200 names have %d payloads, want 6", len(payloads))
			}
		})
	}
}

// What one name adds to its payload must not reach the other names that had an equal one.
func TestASharedPayloadIsNotChangedForItsOtherNames(t *testing.T) {
	for name, s := range builtAndLoaded(t, payloadSet()) {
		t.Run(name, func(t *testing.T) {
			for i := range 50 {
				key := fmt.Sprintf("p%d.example", i)
				if got, want := s.dataDB[key].regex, i == 7; got != want {
					t.Errorf("%s: regex mark %t, want %t", key, got, want)
				}
				if key = fmt.Sprintf("x%d.example", i); s.dataDB[key].hasTop1m {
					t.Errorf("%s: an exact name holds the TOP1M set of the wildcards", key)
				}
				key = fmt.Sprintf("t%d.example", i)
				entry := s.zoneDB[key]
				if !entry.hasTop1m || entry.top1m == nil {
					t.Errorf("%s: no TOP1M set", key)
				}
				if got, want := entry.top1mFallback != nil, i < 3; got != want {
					t.Errorf("%s: a fallback %t, want %t", key, got, want)
				}
				if key = fmt.Sprintf("r%d.example", i); s.zoneDB[key].hasTop1m {
					t.Errorf("%s: TOP1M on a feed without it", key)
				}
			}
		})
	}
}
