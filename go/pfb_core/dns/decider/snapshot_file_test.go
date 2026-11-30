// The DNSBL snapshot file (issue #4303, slice B-b): the Update worker builds the decider's snapshot from the set the Core
// assembler published and the Update's settings, and writes it to one file; a loader reads it back. Today's path is the
// oracle: the Core input (coreinput.Sync) writes the same data as files, and the decider builds from them.
//
// The worker's build equals the Core input's over the build oracle; the loaded snapshot carries the reload snapshot's
// tables and answers every parity corpus case as the fixture expects; a file that does not verify is refused, and the
// swap keeps the live generation.
package decider

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/paritycorpus"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// setFromResources is the set the Core assembler published as resources, as Publish's Result.Set gives it to the worker:
// the inverse of dnsbl's manifestRows.
func setFromResources(t *testing.T, resources map[string]coretest.Resource) dnsbl.Set {
	t.Helper()
	lines := func(id string) []string {
		body := strings.TrimSuffix(string(resources[id].Body), "\n")
		if body == "" {
			return []string{}
		}
		return strings.Split(body, "\n")
	}
	var set dnsbl.Set
	positions := map[*dnsbl.Feed]int{}
	for _, line := range lines(dnsbl.ManifestID) { // a sorted body: the feed rows go by position, as coreinput orders them
		var row struct {
			Kind, BuiltinLogFlag, Domain, TLD, Feed, Group, LogFlag, Provenance, Mode, Resource string
			Top1mEnabled, Top1m                                                                 bool
			Position                                                                            int
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		switch row.Kind {
		case "config":
			set.BuiltinLogFlag, set.Top1mEnabled = row.BuiltinLogFlag, row.Top1mEnabled
		case "whitelist":
			set.Whitelist = append(set.Whitelist, row.Domain)
		case "unlock":
			set.Unlock = append(set.Unlock, row.Domain)
		case "tld_exclusion":
			set.TLDWildcard, set.TLDExclusions = true, append(set.TLDExclusions, row.Domain)
		case "tld_blacklist":
			set.TLDWildcard, set.TLDBlacklist = true, append(set.TLDBlacklist, row.TLD)
		case "feed":
			f := &dnsbl.Feed{Name: row.Feed, Group: row.Group, LogFlag: row.LogFlag, Provenance: row.Provenance, Mode: row.Mode,
				Top1m: row.Top1m, Rows: lines(row.Resource)}
			positions[f] = row.Position
		}
	}
	for _, f := range slices.SortedFunc(maps.Keys(positions), func(a, b *dnsbl.Feed) int { return positions[a] - positions[b] }) {
		set.Feeds = append(set.Feeds, *f)
	}
	if _, ok := resources[dnsbl.Top1mID]; ok {
		set.Top1m = lines(dnsbl.Top1mID)
	}
	if _, ok := resources[dnsbl.SafeSearchID]; ok {
		set.SafeSearch = []dnsbl.SafeSearch{}
		for _, line := range lines(dnsbl.SafeSearchID) {
			var row dnsbl.SafeSearch
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatal(err)
			}
			set.SafeSearch = append(set.SafeSearch, row)
		}
	}
	if _, ok := resources[dnsbl.PSLID]; ok {
		rules := map[string][]string{}
		for _, line := range lines(dnsbl.PSLID) {
			var row struct{ Section, Rule string }
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatal(err)
			}
			rules[row.Section] = append(rules[row.Section], row.Rule)
		}
		var b strings.Builder
		for _, s := range []struct{ name, title string }{{"icann", "ICANN"}, {"private", "PRIVATE"}} {
			b.WriteString("// ===BEGIN " + s.title + " DOMAINS===\n")
			for _, rule := range rules[s.name] {
				b.WriteString(rule + "\n")
			}
			b.WriteString("// ===END " + s.title + " DOMAINS===\n")
		}
		set.PSL = []byte(b.String())
	}
	return set
}

// The worker's build over the published set equals the Core input's build over the files coreinput.Sync writes from it, for
// every build oracle row the Core input builds.
func TestTheSnapshotBuildFromThePublishedSetMatchesTheCoreInput(t *testing.T) {
	goldens := coreGoldens(t, "build_oracle.json")
	rows := bldOracle(t).Build
	compared := 0
	for i := range rows {
		row := &rows[i]
		resources, ok := goldens[row.Name]
		if !ok || row.Want == nil || row.SidecarMode != nil {
			continue // TestDnsblBuildFromCoreMatchesTheFileInput says why such a row has no Core input
		}
		compared++
		t.Run(row.Name, func(t *testing.T) {
			coreDir := t.TempDir()
			syncFromCore(t, coreDir, resources)
			m := bldModule(coreDir, row.Pfb)
			if m.pfb.pfbPyPsl != "" {
				m.pfb.pfbPyPsl = filepath.Join(coreDir, "dnsbl_psl")
			}
			if manifest, _ := row.Manifest.(map[string]any); manifest != nil {
				config, _ := manifest["config"].(map[string]any)
				if regexCap, ok := config["regex_cap"].(bool); ok {
					m.pfb.regexCap = regexCap
				}
			}
			want := m.dnsblBuildFromManifest(filepath.Join(coreDir, "pfb_py_sources.json"))
			if want == nil {
				t.Fatalf("the Core input builds nothing; ledger %q", bldLedger(t, coreDir))
			}
			got, err := buildFromSet(setFromResources(t, resources), &m.pfb)
			if err != nil {
				t.Fatalf("buildFromSet: %v", err)
			}
			for _, field := range buildDiffs(got, want) {
				t.Errorf("%s differs from the Core input's", field)
			}
		})
	}
	if compared < 380 {
		t.Fatalf("compared %d rows, want the full matrix", compared)
	}
}

// snapshotFileDiffs names every table the snapshot file carries that differs between got and want; the PSL rule lists are
// compared as sets (Core publishes them sorted), a compiled regex by its text, and no SafeSearch table equals an empty one.
func snapshotFileDiffs(got, want *snapshot) []string {
	var diffs []string
	for _, pair := range [][3]any{
		{"data_db", got.dataDB, want.dataDB}, {"zone_db", got.zoneDB, want.zoneDB}, {"white_db", got.whiteDB, want.whiteDB},
		{"feed_group_index_db", got.feedGroupIndexDB, want.feedGroupIndexDB}, {"important_rules", got.importantRules, want.importantRules},
		{"rejects", got.rejects, want.rejects}, {"builtin_log_flag", got.builtinLogFlag, want.builtinLogFlag},
	} {
		if !reflect.DeepEqual(pair[1], pair[2]) {
			diffs = append(diffs, pair[0].(string))
		}
	}
	for _, pair := range []struct {
		name      string
		got, want *regexDB
	}{{"regex_db", got.regexDB, want.regexDB}, {"allow_regex_db", got.allowRegexDB, want.allowRegexDB},
		{"user_regex_db", got.userRegexDB, want.userRegexDB}, {"user_allow_regex_db", got.userAllowRegexDB, want.userAllowRegexDB}} {
		if !slices.Equal(regexRows(pair.got), regexRows(pair.want)) {
			diffs = append(diffs, pair.name)
		}
	}
	g, w := got.pslRules, want.pslRules
	for _, pair := range [][3]any{
		{"psl_rules.icann_exact", g.icannExact, w.icannExact}, {"psl_rules.icann_wildcard", g.icannWildcard, w.icannWildcard},
		{"psl_rules.icann_exception", g.icannException, w.icannException}, {"psl_rules.private_exact", g.privateExact, w.privateExact},
		{"psl_rules.private_wildcard", g.privateWildcard, w.privateWildcard},
		{"psl_rules.private_exception", g.privateException, w.privateException},
	} {
		a, b := slices.Compact(slices.Sorted(slices.Values(pair[1].([]string)))), slices.Compact(slices.Sorted(slices.Values(pair[2].([]string))))
		if !slices.Equal(a, b) {
			diffs = append(diffs, pair[0].(string))
		}
	}
	if (got.safeSearchDB == nil) != (want.safeSearchDB == nil) || !maps.Equal(got.safeSearchDB, want.safeSearchDB) {
		diffs = append(diffs, "safe_search_db")
	}
	return diffs
}

// regexRows is a regex DB in order, each entry with its pattern's text.
func regexRows(db *regexDB) []string {
	var rows []string
	for name, e := range db.items() {
		rows = append(rows, fmt.Sprintf("%s %s %t %d %s %s", name, e.re.String(), e.important, e.band, e.groupOwner, e.groupOrigin))
	}
	return rows
}

// Every parity scenario booted on its Core input, then swapped to the snapshot the worker builds from the same published set,
// saved and loaded: the loaded tables equal the Core input's reload snapshot, and every case is answered as the fixture
// expects.
func TestParityCorpusFromTheSnapshotFile(t *testing.T) {
	goldens := coreGoldens(t, "parity.json")
	fixtures := paritycorpus.Fixtures()
	_, source, err := paritycorpus.LoadFamilies(filepath.Join(fixtures, "families.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(fixtures, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	ran := 0
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		if name == "families" {
			continue
		}
		resources, ok := goldens[name]
		if !ok {
			t.Errorf("%s: no Core input in the goldens", name)
			continue
		}
		ran++
		t.Run(name, func(t *testing.T) {
			bootFromFile := func(t *testing.T, s *paritycorpus.Scenario) (*pfbUnbound, *Frontend) {
				t.Helper()
				module := bootFromCoreResources(t, s, resources)
				live := module.snapshot.Load()
				want, err := module.reloadBuildSnapshot() // today's: the reload over the Core input's files
				if err != nil {
					t.Fatalf("reload: %v", err)
				}
				if want != nil { // nil: the Core input does not build; the snapshot file is then built over no data either
					want.safeSearchDB = map[string]safeSearchEntry{}
					if !module.readSafesearch(want.safeSearchDB) {
						want.safeSearchDB = nil
					}
				}

				built, err := snapshotFromSet(setFromResources(t, resources), live.settings, module.reloadUserRegex(live.settings))
				if err != nil {
					t.Fatalf("snapshotFromSet: %v", err)
				}
				path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
				if err := writeSnapshotFile(path, built); err != nil {
					t.Fatalf("writeSnapshotFile: %v", err)
				}
				loaded, err := loadSnapshotFile(path)
				if err != nil {
					t.Fatalf("loadSnapshotFile: %v", err)
				}
				if want != nil {
					for _, field := range snapshotFileDiffs(loaded, want) {
						t.Errorf("%s differs from the Core input's reload snapshot", field)
					}
				}
				if !module.rebuildAndSwap(func() (*snapshot, error) {
					module.finishSnapshot(loaded, live.settings, true)
					return loaded, nil
				}, false) {
					t.Fatal("the loaded snapshot was not swapped in")
				}
				return module, newFrontend(module)
			}
			runScenarioWith(t, file, source, bootFromFile, func(t *testing.T, line string) { t.Error(line) })
		})
	}
	if ran < 60 {
		t.Fatalf("ran %d scenarios, want the full corpus", ran)
	}
}

// smallSet is a published set with a feed of each row shape: a domain, an ABP zone, a feed regex and a TOP1M-filtered group.
func smallSet() dnsbl.Set {
	return dnsbl.Set{BuiltinLogFlag: "1", Top1mEnabled: true, Top1m: []string{"top.example"}, Whitelist: []string{"allowed.example"},
		PSL: []byte("// ===BEGIN ICANN DOMAINS===\ncom\nexample\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n"),
		Feeds: []dnsbl.Feed{
			{Name: "Ads", Group: "DNSBL_G", LogFlag: "1", Rows: []string{"ads.example", "||zone.example^", `/^track[0-9]+\.example$/`}},
			{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true, Rows: []string{"||top.example^"}},
		},
		SafeSearch: []dnsbl.SafeSearch{{Host: "www.google.com", A: "216.239.38.120", AAAA: "2001:4860:4802:32::78"}},
	}
}

// writtenSnapshot is the file WriteSnapshot writes from smallSet and Core's default settings with the Regex List on.
func writtenSnapshot(t *testing.T) string {
	t.Helper()
	dns, policy := coretest.Settings()
	dns["tldWildcard"] = true
	policy["regex"], policy["regexList"] = true, []any{map[string]any{"pattern": `^beacon\.`}}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := WriteSnapshot(path, smallSet(), dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	return path
}

// The file stores each regex as its text, and the load compiles it again: a new program that matches as the built one does.
// The settings reach the build: the Regex List is a user regex, TLD Wildcard loads the PSL.
func TestTheSnapshotFileRecompilesEachRegexFromItsText(t *testing.T) {
	path := writtenSnapshot(t)
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dns, policy := coretest.Settings()
	dns["tldWildcard"] = true
	policy["regex"], policy["regexList"] = true, []any{map[string]any{"pattern": `^beacon\.`}}
	settings, userRegex, err := settingsFromProjections(dns, policy)
	if err != nil {
		t.Fatal(err)
	}
	built, err := snapshotFromSet(smallSet(), settings, userRegex)
	if err != nil {
		t.Fatal(err)
	}
	if diffs := snapshotFileDiffs(loaded, built); len(diffs) > 0 {
		t.Errorf("the loaded snapshot differs from the built one: %q", diffs)
	}
	for _, c := range []struct {
		db        *regexDB
		built     *regexDB
		name, hit string
	}{{loaded.regexDB, built.regexDB, "Ads#0", "track7.example"}, {loaded.userRegexDB, built.userRegexDB, "regex_1", "beacon.example"}} {
		got, ok := c.db.get(c.name)
		want, _ := c.built.get(c.name)
		if !ok || got.re == nil {
			t.Fatalf("%s not loaded: %v", c.name, regexRows(c.db))
		}
		if got.re == want.re || got.re.String() != want.re.String() {
			t.Errorf("%s: loaded %p %q, built %p %q: want a new program from the same text", c.name, got.re, got.re, want.re, want.re)
		}
		if !got.re.MatchString(c.hit) || !got.re.MatchString(strings.ToUpper(c.hit)) || got.re.MatchString("x"+c.hit+"x") {
			t.Errorf("%s: %q does not match as the built program does", c.name, got.re)
		}
	}
	if len(loaded.pslRules.icannExact) == 0 {
		t.Error("TLD Wildcard is on, yet the snapshot carries no PSL rules")
	}
	if entry := loaded.zoneDB["top.example"]; entry == nil || entry.top1m == nil || len(entry.top1m) != 1 {
		t.Errorf("the TOP1M-filtered zone does not carry the TOP1M set: %+v", entry)
	}
}

// A file the loader cannot verify is refused, whatever is wrong with it, and a swap that loads it keeps the live generation.
func TestASnapshotFileThatDoesNotVerifyIsRefusedAndTheLiveGenerationKept(t *testing.T) {
	good, err := os.ReadFile(writtenSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	header := len(snapshotMagic) + 4
	resum := func(b []byte) []byte { // a valid trailer over the changed bytes, so the check under test is not the checksum's
		sum := xxh3.Hash128(b[:len(b)-16]).Bytes()
		copy(b[len(b)-16:], sum[:])
		return b
	}
	changed := func(f func(b []byte) []byte) []byte { return f(slices.Clone(good)) }
	cases := map[string][]byte{
		"empty":        {},
		"header only":  good[:header],
		"truncated":    good[:len(good)-1],
		"no trailer":   good[:len(good)-16],
		"body byte":    changed(func(b []byte) []byte { b[header+10] ^= 1; return b }),
		"trailer byte": changed(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
		"magic":        changed(func(b []byte) []byte { b[0] ^= 1; return resum(b) }),
		"older version": changed(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[len(snapshotMagic):], snapshotVersion-1)
			return resum(b)
		}),
		"newer version": changed(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[len(snapshotMagic):], snapshotVersion+1)
			return resum(b)
		}),
		"body not gob": changed(func(b []byte) []byte { clear(b[header : len(b)-16]); return resum(b) }),
		"extra data":   resum(append(slices.Clone(good), make([]byte, 16)...)),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if s, err := loadSnapshotFile(path); err == nil || s != nil {
				t.Fatalf("loadSnapshotFile = %v, %v; want a refusal", s, err)
			}
			m := &pfbUnbound{}
			live := newSnapshot()
			m.snapshot.Store(live)
			if m.rebuildAndSwap(func() (*snapshot, error) { return loadSnapshotFile(path) }, false) || m.snapshot.Load() != live {
				t.Error("a swap from the refused file replaced the live generation")
			}
		})
	}
	if s, err := loadSnapshotFile(filepath.Join(t.TempDir(), "absent")); err == nil || s != nil {
		t.Errorf("an absent file loads: %v, %v", s, err)
	}
}

// benchSet is a published set of realistic size: n domains, n/10 ABP zones, n/10 TOP1M names filtering one group, 200 feed
// regex, spread over 20 feeds.
func benchSet(n int) dnsbl.Set {
	set := dnsbl.Set{BuiltinLogFlag: "1", Top1mEnabled: true, PSL: smallSet().PSL}
	for i := range n / 10 {
		set.Top1m = append(set.Top1m, fmt.Sprintf("popular%07d.example", i))
	}
	for f := range 20 {
		feed := dnsbl.Feed{Name: fmt.Sprintf("Feed%02d", f), Group: fmt.Sprintf("DNSBL_G%d", f%4), LogFlag: "1", Top1m: f == 0}
		for i := f; i < n; i += 20 {
			feed.Rows = append(feed.Rows, fmt.Sprintf("host%07d.ads%d.example", i, i%97))
		}
		for i := f; i < n/10; i += 20 {
			feed.Rows = append(feed.Rows, fmt.Sprintf("||zone%07d.example^", i))
		}
		for i := f; i < 200; i += 20 {
			feed.Rows = append(feed.Rows, fmt.Sprintf(`/^tracker%d[0-9]*\.example$/`, i))
		}
		slices.Sort(feed.Rows)
		set.Feeds = append(set.Feeds, feed)
	}
	return set
}

// peakHeap runs f and returns the most heap its objects held above what they held before it, sampled every millisecond.
func peakHeap(f func()) uint64 {
	runtime.GC()
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	read := func() uint64 { metrics.Read(sample); return sample[0].Value.Uint64() }
	base, peak := read(), atomic.Uint64{}
	done := make(chan struct{})
	go func() {
		for {
			peak.Store(max(peak.Load(), read()))
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	f()
	peak.Store(max(peak.Load(), read()))
	close(done)
	return peak.Load() - min(base, peak.Load())
}

// BenchmarkSnapshotFile reports, at 1M domains, the peak heap of today's rebuild from the Core input's files, of the worker's
// build and write, and of Core's load, and the file's size. Reported, not gated.
func BenchmarkSnapshotFile(b *testing.B) {
	settings := newModuleSettings("")
	set := benchSet(1_000_000)
	dir := b.TempDir()
	path := filepath.Join(dir, "dnsbl.snapshot")

	// Today's input: the manifest, the raw feed files and the TOP1M sidecar coreinput writes.
	var feeds []map[string]any
	for _, f := range set.Feeds {
		if err := os.WriteFile(filepath.Join(dir, f.Name+".txt"), []byte(strings.Join(f.Rows, "\n")+"\n"), 0o600); err != nil {
			b.Fatal(err)
		}
		feeds = append(feeds, map[string]any{"raw": f.Name + ".txt", "feed": f.Name, "group": f.Group, "log_flag": f.LogFlag, "top1m": f.Top1m})
	}
	if err := os.WriteFile(filepath.Join(dir, "pfb_py_top1m.txt"), []byte(strings.Join(set.Top1m, "\n")+"\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	manifest, _ := json.Marshal(map[string]any{"version": 1, "config": map[string]any{"builtin_log_flag": "1", "top1m_enabled": true},
		"feeds": feeds})
	if err := os.WriteFile(filepath.Join(dir, "pfb_py_sources.json"), manifest, 0o600); err != nil {
		b.Fatal(err)
	}

	b.Run("file-rebuild", func(b *testing.B) {
		for b.Loop() {
			b.ReportMetric(float64(peakHeap(func() {
				m := bldModuleIn(dir)
				build := m.dnsblBuildFromManifest(filepath.Join(dir, "pfb_py_sources.json"))
				if build == nil {
					b.Fatal("today's file input builds nothing")
				}
				runtime.KeepAlive(composeSnapshot(build, nil))
			})), "peak-heap-bytes")
		}
	})
	b.Run("build+write", func(b *testing.B) {
		for b.Loop() {
			b.ReportMetric(float64(peakHeap(func() {
				built, err := snapshotFromSet(set, &settings, nil)
				if err != nil {
					b.Fatal(err)
				}
				if err := writeSnapshotFile(path, built); err != nil {
					b.Fatal(err)
				}
			})), "peak-heap-bytes")
		}
		info, err := os.Stat(path)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(info.Size()), "file-bytes")
	})
	b.Run("load", func(b *testing.B) {
		for b.Loop() {
			b.ReportMetric(float64(peakHeap(func() {
				loaded, err := loadSnapshotFile(path)
				if err != nil {
					b.Fatal(err)
				}
				runtime.KeepAlive(loaded)
			})), "peak-heap-bytes")
		}
	})
}
