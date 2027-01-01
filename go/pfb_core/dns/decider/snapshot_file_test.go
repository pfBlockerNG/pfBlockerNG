// The DNSBL snapshot file (issue #4303, slice B-b): the Update worker builds the decider's snapshot from the set the Core
// assembler published and the Update's settings, and writes it to one file; a loader reads it back, and Core's decider serves
// it (slice B-c). The fixture modules of the other tests reach their data through it too (initStandard).
//
// The settings reach the build; each regex is compiled again from its text; a file that does not verify is refused, and the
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
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// snapshotFileDiffs names every table the snapshot file carries that differs between got and want; the PSL rule lists are
// compared as sets (Core publishes them sorted), a compiled regex by its text, and no SafeSearch table equals an empty one. want has its
// tables by name; those of a loaded got are looked up (named).
func snapshotFileDiffs(got, want *snapshot) []string {
	got = named(got, want)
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

// smallSetRows is how many rows and TOP1M names smallSet holds.
const smallSetRows = 7

// smallSet is a published set with a feed of each row shape: a domain, an ABP zone, a feed regex, a TOP1M-filtered group and Custom Sources.
func smallSet() dnsbl.Set {
	return dnsbl.Set{BuiltinLogFlag: "1", Top1mEnabled: true, Top1m: []string{"top.example"},
		PSL: []byte("// ===BEGIN ICANN DOMAINS===\ncom\nexample\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n"),
		Feeds: []dnsbl.Feed{
			{Name: "Ads", Group: "DNSBL_G", LogFlag: "1", Rows: []string{"ads.example", "||zone.example^", `/^track[0-9]+\.example$/`}},
			{Name: "Top", Group: "DNSBL_T", LogFlag: "1", Top1m: true, Rows: []string{"||top.example^"}},
			permitsOf("allowed.example"), contentOf("regex", "", "1", `000001 ^beacon\.`),
		},
		SafeSearch: []dnsbl.SafeSearch{{Host: "www.google.com", A: "216.239.38.120", AAAA: "2001:4860:4802:32::78"}},
	}
}

// writtenSnapshot is the file WriteSnapshot writes from smallSet and Core's default settings.
func writtenSnapshot(t *testing.T) string {
	t.Helper()
	dns, policy := coretest.Settings()
	dns["tldWildcard"] = true
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if _, err := WriteSnapshot(path, smallSet(), dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	return path
}

// The file stores each regex as its text, and the load compiles it again: a new program that matches as the built one does.
// The settings reach the build: TLD Wildcard loads the PSL.
func TestTheSnapshotFileRecompilesEachRegexFromItsText(t *testing.T) {
	path := writtenSnapshot(t)
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dns, policy := coretest.Settings()
	dns["tldWildcard"] = true
	settings, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	built, err := snapshotFromSet(smallSet(), settings)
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
	}{{loaded.regexDB, built.regexDB, "Ads#0", "track7.example"}, {loaded.userRegexDB, built.userRegexDB, "Mine#regex_1", "beacon.example"}} {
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
	if entry := named(loaded, built).zoneDB["top.example"]; entry == nil || entry.top1m == nil || len(entry.top1m) != 1 {
		t.Errorf("the TOP1M-filtered zone does not carry the TOP1M set: %+v", entry)
	}
}

func TestSnapshotWithoutDenyAllowStillLoads(t *testing.T) {
	data, err := os.ReadFile(writtenSnapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(data[len(snapshotMagic):], snapshotVersionWithoutDenyAllow)
	payload, trailer := data[:len(data)-16], data[len(data)-16:]
	checksum := xxh3.Hash128(payload).Bytes()
	copy(trailer, checksum[:])
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if snap.hashes.zoneEntry("zone.example") == nil || snap.regexDB.len() == 0 {
		t.Error("loading the old snapshot lost a block or regex")
	}
	if err := CheckSnapshot(path); err != nil {
		t.Errorf("the old snapshot failed the digest check: %v", err)
	}
	if err := keepPrevious(path); err != nil {
		t.Fatal(err)
	}
	if previous, err := os.ReadFile(path + previousSuffix); err != nil || !slices.Equal(previous, data) {
		t.Errorf("the working old snapshot was not preserved: %v", err)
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
			binary.BigEndian.PutUint32(b[len(snapshotMagic):], snapshotVersionWithoutDenyAllow-1)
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
			if m.rebuildAndSwap(func() (*snapshot, error) { return loadSnapshotFile(path) }) || m.snapshot.Load() != live {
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
				runtime.KeepAlive(composeSnapshot(build))
			})), "peak-heap-bytes")
		}
	})
	b.Run("build+write", func(b *testing.B) {
		for b.Loop() {
			b.ReportMetric(float64(peakHeap(func() {
				built, err := snapshotFromSet(set, &settings)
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
