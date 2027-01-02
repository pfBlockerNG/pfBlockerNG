// The DNSBL snapshot file (issue #4303, slice B-b): the Update worker builds the decider's snapshot from the DNSBL set it
// published and the Update's dns and policy/dnsbl settings, in memory, and writes it to one file; Core loads it (slice B-c).
//
// The file is the magic, a big-endian uint32 version, a gob stream, and the xxh3-128 of all that before it. The stream is a
// snapshotHeader, then each large table in chunks of at most snapshotChunk records, in the header's order: the block payloads
// (one flat table, each payload's fallback and apex an index of an earlier one), dataDB, zoneDB, whiteDB, the TOP1M set and
// SafeSearch. The loader fills its tables chunk by chunk, each name as its hash (nameHashes), so no copy of the whole file or table sits beside them. Keys are
// written sorted, so one input gives the same bytes. A file whose magic, version, stream or digest does not read is refused
// whole, so the caller keeps the generation it serves. A regex is stored as its text and compiled again on load.
//
// After Baseline's tables come those of each Group Policy's layer in the same form, a snapshotHeader of its own first (snapshot_layers.go).
//
// The file holds the DNSBL tables, SafeSearch and the TLD Allow, IDN Blocking and CNAME Validation settings the build used
// (fileTLDAllow, fileIDNCname), and of Baseline not what the settings decide at query time (the Group Policy bypass, statistics), which
// the loader leaves at newSnapshot's defaults and the module composes from Core's settings (snapshot_host.go).
package decider

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"iter"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/abprule"
	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

const (
	snapshotMagic = "pfbDNSBL"
	// Snapshots written with exclusions need a reader that can enforce them. Version 1 remains readable.
	snapshotVersionWithoutDenyAllow = 1
	snapshotVersion                 = 2
	snapshotChunk                   = 4096
)

// snapshotTotalRAM is the RAM the worker's gate measures; a test's seam.
var snapshotTotalRAM = totalPhysicalRAM

// snapshotHeader is the stream's first value: the small tables whole, and the record count of each chunked one.
type snapshotHeader struct {
	Blocks, Data, Zone, White, Top1m, SafeSearch int
	Spared                                       int  // top1mSpared; none in a file written without it
	HasSafeSearch                                bool // false: Core published no SafeSearch table
	ImportantRules                               bool
	BuiltinLogFlag                               string
	FeedGroups                                   [][2]string    // by index
	Regex                                        [4][]fileRegex // block, allow, user block, user allow
	Rejects                                      []fileReject
	PSL                                          [6][]string // icann exact, wildcard, exception; private exact, wildcard, exception
	// TLDAllow and IDNCname read as nil from a file written without them. Those files keep the same version, as with fileBlock's Regex.
	TLDAllow *fileTLDAllow
	IDNCname *fileIDNCname
	Clients  []byte      // Policies.Clients; nil in a layer's own header
	Layers   []fileLayer // none in a layer's own header, nor in a file written before there were any
	NoAAAA   []string    // the names of the sources on No AAAA, with a leading dot for all below one too
}

// fileTLDAllow and fileIDNCname are the settings a query reads that wait for the next Update, as the build had them (issues #4806,
// #4828). They are two records because a file can hold the first without the second.
type fileTLDAllow struct {
	On           bool
	TLDs         []string
	AllowPrivate bool // pslAllowPrivate
}

type fileIDNCname struct {
	IDN                                IdnMode
	BlockMalicious, EscalateSuspicious bool
	Cname                              bool
}

// recordSettings has s carry, as the settings it was built with, those of set that it does not carry yet.
func (s *snapshot) recordSettings(set *pfbSettings) {
	if s.tldAllowBuilt == nil {
		s.tldAllowBuilt = &fileTLDAllow{On: set.tldAllow, TLDs: set.tldAllowList, AllowPrivate: set.pslAllowPrivate}
	}
	if s.idnCnameBuilt == nil {
		s.idnCnameBuilt = &fileIDNCname{IDN: set.idnMode, BlockMalicious: set.pythonIdnBlockMalicious,
			EscalateSuspicious: set.pythonIdnEscalateSuspicious, Cname: set.pythonCname}
	}
}

// fileBlock is a blockEntry; Fallback and Apex are 1 + the index of an earlier fileBlock, 0 for none.
type fileBlock struct {
	DenyAllow                                                                 []string
	Log                                                                       string
	Index, Band                                                               int
	Important, HasGroupOwner, HasGroupOrigin, Top1m, HasTop1m, SubdomainsOnly bool // Top1m: the entry holds the TOP1M set
	GroupOwner, GroupOrigin                                                   string
	Fallback, Apex                                                            int
	// Regex reads as false from a file written without it. Those files keep the same version, since refusing them would
	// stop blocking until the next Update writes a new one.
	Regex bool
}

// fileKeyed is a dataDB or zoneDB key and the index of its fileBlock.
type fileKeyed struct {
	Key   string
	Block int
}

type fileWhite struct {
	Key                                            string
	Legacy, Wildcard, Important, HasBand, HasIndex bool
	Band, Index                                    int
	WildcardBand                                   int // 0 in a file written without it
}

type fileRegex struct {
	DenyAllow               []string
	Name, Pattern           string // Pattern: the compiled program's text
	Important               bool
	Band                    int
	GroupOwner, GroupOrigin string
	Log                     string // "" in a file written without it
}

type fileReject struct {
	Feed, Group string
	Buckets     []fileBucket
}

type fileBucket struct {
	Name  string
	Count int
}

type fileSafeSearch struct{ Host, A, AAAA, List string }

// WriteSnapshot builds the decider's snapshot from set, the DNSBL set Publish published (its Result.Set), and the dns and
// policy/dnsbl settings of the same Update, with the Group Policies (none, or one argument), and writes it to path. A box the reload's RAM gate says
// cannot hold the build, a failure or a panic is an error, and path keeps the file it had. regexes is what GetDNSStatus counts once the file is
// served.
func WriteSnapshot(path string, set dnsbl.Set, dns, policy map[string]any, policies ...Policies) (regexes int, err error) {
	defer caught(&err)
	builds, clients, layers, err := gatedBuilds(set, dns, policy, policies)
	if err != nil {
		return 0, err
	}
	var base *snapshot
	for i, l := range builds {
		s, err := cappedSnapshot(l.Set, l.settings)
		if err != nil {
			return 0, l.fault(err)
		}
		if i == 0 {
			base, s.top1m = s, nil // it permits only in a policy
			continue
		}
		s.policyID, s.off = l.ID, l.Off
		layers[l.ID] = s
	}
	base.clients, base.layers = clients, layers
	if err := writeSnapshotFile(path, base); err != nil {
		return 0, err
	}
	return base.regexes(), nil
}

// ErrRAM is the refusal of a build that the box's RAM cannot hold.
var ErrRAM = errors.New("would not fit total RAM")

// CheckRAM is the RAM gate of WriteSnapshot, with the same arguments: an ErrRAM when it would refuse the build, or what else is wrong. It
// builds nothing.
func CheckRAM(set dnsbl.Set, dns, policy map[string]any, policies ...Policies) (err error) {
	defer caught(&err)
	_, _, _, err = gatedBuilds(set, dns, policy, policies)
	return err
}

// ChargedBytes is what the RAM gate charges for feeds alone.
func ChargedBytes(feeds []dnsbl.Feed, regexCap bool) uint64 {
	retained, _ := snapshotRetainedBytes(dnsbl.Set{Feeds: feeds}, regexCap, math.MaxUint64)
	return retained
}

// caught has a panic of a snapshot's build be its error.
func caught(err *error) {
	if v := recover(); v != nil {
		*err = fmt.Errorf("the DNSBL snapshot build panicked: %v", v)
	}
}

// gatedBuild is a Layer that passed the RAM gate, its set capped, with its settings.
type gatedBuild struct {
	Layer
	settings *pfbSettings
}

// gatedBuilds are the builds of a snapshot, Baseline's first, once the RAM gate passes them all together; layers has a nil for each policy
// that bypasses all.
func gatedBuilds(set dnsbl.Set, dns, policy map[string]any, policies []Policies) (builds []gatedBuild, clients []byte, layers map[string]*snapshot, err error) {
	total, known := snapshotTotalRAM()
	if !known {
		return nil, nil, nil, errors.New("the box's total RAM is unknown, so the RAM gate declines the build")
	}
	fits := func(retained uint64) bool {
		return reloadRAMGateBytesOK(retained, func() (uint64, bool) { return total, true })
	}
	builds, layers = []gatedBuild{{Layer: Layer{Set: set, DNS: dns, Policy: policy}}}, map[string]*snapshot{}
	for _, p := range policies {
		clients = p.Clients
		for _, l := range p.Layers {
			if layers[l.ID] = nil; !l.Bypass {
				builds = append(builds, gatedBuild{Layer: l})
			}
		}
	}
	// The rows alone are judged first: no pattern is measured for a set whose rows do not fit.
	// shortcut: a group that several policies use is built, and so charged, once for each; share its tables if that stops fitting
	entries := 0
	for _, l := range builds {
		entries += len(l.Set.Top1m)
		counted := map[string]bool{}
		for _, f := range l.Set.Feeds {
			if !counted[f.Name] { // two feeds of one name share one body
				counted[f.Name], entries = true, entries+len(f.Rows)
			}
		}
	}
	if rows := uint64(entries) * RELOAD_BYTES_PER_ENTRY; !fits(rows) {
		return nil, nil, nil, fmt.Errorf("RAM-constrained box: the build of %d entries (projected ~%d MiB) %w", entries, 2*rows>>20, ErrRAM)
	}
	var retained uint64
	for i := range builds {
		l := &builds[i]
		if l.settings, _, err = (&pfbUnbound{}).settingsFromProjections(l.DNS, l.Policy, ""); err != nil {
			return nil, nil, nil, l.fault(err)
		}
		// A feed over a per-feed regex cap serves none of its regex rules: the gate and the build read the capped set.
		l.Set, _ = capRegexFeeds(l.Set, l.settings.regexCap)
		more, entries := cappedRetainedBytes(l.Set, l.settings.regexCap, reloadRAMBudget(total))
		if retained += more; !fits(retained) {
			return nil, nil, nil, l.fault(fmt.Errorf("RAM-constrained box: the build of %d entries (projected over ~%d MiB) %w",
				entries, 2*retained>>20, ErrRAM))
		}
	}
	return builds, clients, layers, nil
}

// snapshotRetainedBytes is what set's rows retain once built, as the RAM gate charges them, and the
// count of entries. build() reads one body per feed name (the last feed's rows) and keeps an entry per row of it once, and
// compiles each feed regex rule it serves (feedRegexRules), and each pattern of a Custom Source. Each served rule is charged
// its compiled program. It stops adding once past budget.
func snapshotRetainedBytes(set dnsbl.Set, regexCap bool, budget uint64) (retained uint64, entries int) {
	capped, _ := capRegexFeeds(set, regexCap)
	return cappedRetainedBytes(capped, regexCap, budget)
}

// cappedRetainedBytes is snapshotRetainedBytes of a set capRegexFeeds has capped.
func cappedRetainedBytes(set dnsbl.Set, regexCap bool, budget uint64) (retained uint64, entries int) {
	bodies := map[string][]string{}
	var patterns []string
	charged := map[[2]string]bool{} // a source has its programs once to block and once to allow
	for _, f := range set.Feeds {
		if use := [2]string{f.Name, f.Mode}; f.Content == "regex" && !charged[use] {
			charged[use] = true
			for _, entry := range sourceRegexEntries(f.Rows) {
				patterns = append(patterns, entry.pattern)
			}
		}
		bodies[f.Name] = f.Rows
	}
	entries = len(set.Top1m)
	for _, rows := range bodies {
		entries += len(rows)
	}
	retained = uint64(entries) * RELOAD_BYTES_PER_ENTRY
	if retained > budget {
		return retained, entries
	}
	for _, f := range set.Feeds {
		if f.Content != "" || f.Mode == dnsbl.NoAAAA || !compilesRegex(f) {
			continue
		}
		for _, row := range f.Rows {
			if !strings.Contains(row, "denyallow") {
				continue
			}
			options := abprule.Options(row)
			if abprule.HasDenyAllow(options) {
				// Charge the option text and one string slot per possible exclusion.
				const stringSlotBytes = 16 // two words on supported 64-bit targets
				retained += uint64(len(options) + stringSlotBytes*(1+strings.Count(options, "|")))
				if retained > budget {
					return retained, entries
				}
			}
		}
	}
	for _, r := range feedRegexRules(set) {
		patterns = append(patterns, r.keyOrPattern)
	}
	for _, pattern := range patterns {
		if retained += regexrules.RetainedBytes(pattern, regexCap); retained > budget {
			return retained, entries
		}
	}
	return retained, entries
}

// snapshotFromSet is the snapshot of set, with settings: its tables and SafeSearch.
func snapshotFromSet(set dnsbl.Set, settings *pfbSettings) (*snapshot, error) {
	capped, _ := capRegexFeeds(set, settings.regexCap) // a feed over a per-feed regex cap serves none of its regex rules
	return cappedSnapshot(capped, settings)
}

// cappedSnapshot is snapshotFromSet of a set capRegexFeeds has capped.
func cappedSnapshot(set dnsbl.Set, settings *pfbSettings) (*snapshot, error) {
	noAAAA := noAAAANames(set.Feeds)
	set.Feeds = slices.DeleteFunc(slices.Clone(set.Feeds), func(f dnsbl.Feed) bool { return f.Mode == dnsbl.NoAAAA })
	build, err := buildFromSet(set, settings)
	if err != nil {
		return nil, err
	}
	s := composeSnapshot(build)
	s.noAAAADB = noAAAA
	s.recordSettings(settings)
	s.safeSearchDB, s.freshSafeSearch = nil, true
	if set.SafeSearch != nil {
		s.safeSearchDB = make(map[string]safeSearchEntry, len(set.SafeSearch))
		for _, row := range set.SafeSearch {
			s.safeSearchDB[row.Host] = safeSearchEntry{a: row.A, aaaa: row.AAAA, list: row.List}
		}
	}
	return s, nil
}

// noAAAANames is the names of the feeds that have no IPv6 address, each with whether every name below it has none either (issue #6168).
func noAAAANames(feeds []dnsbl.Feed) map[string]bool {
	names := map[string]bool{}
	for _, f := range feeds {
		if f.Mode != dnsbl.NoAAAA {
			continue
		}
		for _, row := range f.Rows {
			name, below := strings.CutPrefix(row, ".")
			names[name] = names[name] || below || f.Content == "tlds"
		}
	}
	return names
}

// buildFromSet is build() over set, a set capRegexFeeds has capped: each feed a manifest row, its rows its raw lines,
// TOP1M its rows (normalise strips them), the PSL authority its text, and the settings' build switches.
func buildFromSet(set dnsbl.Set, settings *pfbSettings) (*buildResult, error) {
	if !slices.Contains([]string{"0", "1", "2", "3", "4", "5", "6"}, set.BuiltinLogFlag) {
		return nil, generationErrorf(`DNSBL builtin log flag must be one of "0".."6"`)
	}
	var rules pslRules
	privatePolicy, icannPolicy := settings.pslFeedPrivatePolicy, settings.pslFeedIcannPolicy
	dotted := slices.ContainsFunc(set.Feeds, func(f dnsbl.Feed) bool { // a denied domain with its subdomains, unless it is a public suffix
		return f.Provenance == "user" && f.Mode != "permit" && slices.ContainsFunc(f.Rows, func(row string) bool { return strings.HasPrefix(row, ".") })
	})
	if dotted || settings.pythonTldWildcard || settings.tldAllow || privatePolicy != "honor" || icannPolicy != "honor" {
		var err error
		if rules, err = parsePslAuthority(set.PSL); err != nil {
			return nil, &valueError{"PSL authority: " + err.Error()}
		}
	}
	config := buildConfig{
		pslRules:             rules,
		pslWildcardEnabled:   settings.pythonTldWildcard,
		pslIncludePrivate:    settings.pslIncludePrivate,
		pslFeedPrivatePolicy: privatePolicy,
		pslFeedIcannPolicy:   icannPolicy,
		regexCap:             settings.regexCap,
		builtinLogFlag:       set.BuiltinLogFlag,
		tldWildcardExclusion: set.TLDExclusions,
	}
	var manifest buildManifest
	bodies := map[string][]string{}
	for _, f := range set.Feeds {
		mode, provenance := "deny", "feed"
		if f.Mode == "permit" {
			mode = "permit"
		}
		if f.Provenance == "user" {
			provenance = "user"
		}
		manifest.feeds = append(manifest.feeds, manifestFeed{raw: f.Name, feed: f.Name, group: f.Group, logFlag: f.LogFlag,
			mode: mode, provenance: provenance, content: f.Content,
			top1m: f.Top1m && provenance != "user"}) // what the administrator lists comes before TOP1M
		bodies[f.Name] = f.Rows
	}
	top1m := lineSeq(nil)
	if set.Top1mEnabled {
		top1m = lineSeq(set.Top1m)
	}
	return build(manifest, config, func(raw string) iter.Seq2[string, error] { return lineSeq(bodies[raw]) }, set.Top1mEnabled, top1m)
}

// chunks is s in slices of at most snapshotChunk.
func chunks[T any](s []T) iter.Seq[[]T] {
	return func(yield func([]T) bool) {
		for len(s) > 0 {
			n := min(len(s), snapshotChunk)
			if !yield(s[:n]) {
				return
			}
			s = s[n:]
		}
	}
}

// writeSnapshotFile writes s to path through path.tmp, synced and renamed over path, whose file stays as the previous one (keepPrevious):
// a failure or a panic leaves path as it was and removes path.tmp. A leftover path.tmp is truncated. The name is fixed: only one Update worker runs at a time, under
// the Update lock.
func writeSnapshotFile(path string, s *snapshot) (err error) {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := encodeSnapshot(f, s); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = keepPrevious(path) // the new snapshot matters more than the fallback
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

// encodeSnapshot writes the file's bytes to out.
func encodeSnapshot(out io.Writer, s *snapshot) error {
	h := xxh3.New128()
	w := bufio.NewWriterSize(io.MultiWriter(out, h), 1<<20)
	w.WriteString(snapshotMagic)
	binary.Write(w, binary.BigEndian, uint32(snapshotVersion))
	enc := gob.NewEncoder(w)
	if err := encodeTables(enc, s); err != nil {
		return err
	}
	for _, id := range slices.Sorted(maps.Keys(s.layers)) {
		if layer := s.layers[id]; layer != nil {
			if err := encodeTables(enc, layer); err != nil {
				return fmt.Errorf("the Group Policy %s: %w", id, err)
			}
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	sum := h.Sum128().Bytes()
	_, err := out.Write(sum[:])
	return err
}

// encodeTables writes the header and the tables of s. Every zone that holds a TOP1M set must hold the same one, as build() gives
// them.
func encodeTables(enc *gob.Encoder, s *snapshot) error {
	// The payloads, children before parents (the build's graph has no cycle), shared ones once.
	var blocks []*blockEntry
	index := map[*blockEntry]int{}
	top1m := s.top1m
	add := func(root *blockEntry) error {
		for stack := []*blockEntry{root}; len(stack) > 0; {
			e := stack[len(stack)-1]
			if _, done := index[e]; done {
				stack = stack[:len(stack)-1]
				continue
			}
			pending := false
			for _, c := range [2]*blockEntry{e.top1mFallback, e.apex} {
				if _, done := index[c]; c != nil && !done {
					stack, pending = append(stack, c), true
				}
			}
			if pending {
				continue
			}
			if e.top1m != nil {
				if top1m == nil {
					top1m = e.top1m
				} else if reflect.ValueOf(e.top1m).UnsafePointer() != reflect.ValueOf(top1m).UnsafePointer() {
					return errors.New("the snapshot's zones hold two TOP1M sets")
				}
			}
			index[e] = len(blocks)
			blocks = append(blocks, e)
			stack = stack[:len(stack)-1]
		}
		return nil
	}
	dataKeys, zoneKeys, sparedKeys := slices.Sorted(maps.Keys(s.dataDB)), slices.Sorted(maps.Keys(s.zoneDB)), slices.Sorted(maps.Keys(s.top1mSpared))
	for _, pair := range []struct {
		keys []string
		db   map[string]*blockEntry
	}{{dataKeys, s.dataDB}, {zoneKeys, s.zoneDB}, {sparedKeys, s.top1mSpared}} {
		for _, key := range pair.keys {
			if err := add(pair.db[key]); err != nil {
				return err
			}
		}
	}
	whiteKeys, top1mNames := slices.Sorted(maps.Keys(s.whiteDB)), slices.Sorted(maps.Keys(top1m))
	ssHosts := slices.Sorted(maps.Keys(s.safeSearchDB))

	hdr := snapshotHeader{Blocks: len(blocks), Data: len(dataKeys), Zone: len(zoneKeys), White: len(whiteKeys), Top1m: len(top1mNames), Spared: len(sparedKeys),
		SafeSearch: len(ssHosts), HasSafeSearch: s.safeSearchDB != nil, ImportantRules: s.importantRules, BuiltinLogFlag: s.builtinLogFlag,
		Clients: s.clients, TLDAllow: s.tldAllowBuilt, IDNCname: s.idnCnameBuilt}
	hdr.FeedGroups = make([][2]string, len(s.feedGroupIndexDB))
	for i, fg := range s.feedGroupIndexDB {
		if i < 0 || i >= len(hdr.FeedGroups) {
			return fmt.Errorf("feed/group index %d is not dense", i)
		}
		hdr.FeedGroups[i] = [2]string{fg.feed, fg.group}
	}
	for i, db := range []*regexDB{s.regexDB, s.allowRegexDB, s.userRegexDB, s.userAllowRegexDB} {
		for name, e := range db.items() {
			hdr.Regex[i] = append(hdr.Regex[i], fileRegex{Name: name, Pattern: e.text(), Important: e.important, Band: e.band, GroupOwner: e.groupOwner,
				GroupOrigin: e.groupOrigin, Log: e.log, DenyAllow: e.denyAllow})
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(s.rejects), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
		r := fileReject{Feed: key[0], Group: key[1]}
		for _, name := range slices.Sorted(maps.Keys(s.rejects[key])) {
			r.Buckets = append(r.Buckets, fileBucket{name, s.rejects[key][name]})
		}
		hdr.Rejects = append(hdr.Rejects, r)
	}
	r := s.pslRules
	hdr.PSL = [6][]string{r.icannExact, r.icannWildcard, r.icannException, r.privateExact, r.privateWildcard, r.privateException}
	for _, id := range slices.Sorted(maps.Keys(s.layers)) {
		layer := fileLayer{ID: id, Bypass: s.layers[id] == nil}
		if !layer.Bypass {
			layer.Off = s.layers[id].off
		}
		hdr.Layers = append(hdr.Layers, layer)
	}
	for _, name := range slices.Sorted(maps.Keys(s.noAAAADB)) {
		if s.noAAAADB[name] {
			name = "." + name
		}
		hdr.NoAAAA = append(hdr.NoAAAA, name)
	}

	if err := enc.Encode(hdr); err != nil {
		return err
	}
	ref := func(e *blockEntry) int {
		if e == nil {
			return 0
		}
		return index[e] + 1
	}
	for part := range chunks(blocks) {
		out := make([]fileBlock, len(part))
		for i, e := range part {
			out[i] = fileBlock{Log: e.log, Index: e.index, Band: e.band, Important: e.important, HasGroupOwner: e.hasGroupOwner,
				HasGroupOrigin: e.hasGroupOrigin, Top1m: e.top1m != nil, HasTop1m: e.hasTop1m, SubdomainsOnly: e.subdomainsOnly,
				GroupOwner: e.groupOwner, GroupOrigin: e.groupOrigin, Fallback: ref(e.top1mFallback), Apex: ref(e.apex),
				Regex: e.regex, DenyAllow: e.denyAllow}
		}
		if err := enc.Encode(out); err != nil {
			return err
		}
	}
	keyed := func(keys []string, db map[string]*blockEntry) error {
		for part := range chunks(keys) {
			out := make([]fileKeyed, len(part))
			for i, key := range part {
				out[i] = fileKeyed{key, index[db[key]]}
			}
			if err := enc.Encode(out); err != nil {
				return err
			}
		}
		return nil
	}
	if err := cmp.Or(keyed(dataKeys, s.dataDB), keyed(zoneKeys, s.zoneDB)); err != nil {
		return err
	}
	for part := range chunks(whiteKeys) {
		out := make([]fileWhite, len(part))
		for i, key := range part {
			e := s.whiteDB[key]
			out[i] = fileWhite{key, e.legacy, e.wildcard, e.important, e.hasBand, e.hasIndex, e.band, e.index, e.wildcardBand}
		}
		if err := enc.Encode(out); err != nil {
			return err
		}
	}
	for part := range chunks(top1mNames) {
		if err := enc.Encode(part); err != nil {
			return err
		}
	}
	for part := range chunks(ssHosts) {
		out := make([]fileSafeSearch, len(part))
		for i, host := range part {
			e := s.safeSearchDB[host]
			out[i] = fileSafeSearch{host, e.a, e.aaaa, e.list}
		}
		if err := enc.Encode(out); err != nil {
			return err
		}
	}
	return keyed(sparedKeys, s.top1mSpared)
}

// loadSnapshotFile reads the snapshot path holds, its regex compiled and the listed names as their hashes (nameHashes). A file that does
// not verify is an error.
func loadSnapshotFile(path string) (*snapshot, error) {
	s, err := decodeSnapshot(path)
	for n := 1; n < hashAttempts && errors.Is(err, errSameHash); n++ {
		s, err = decodeSnapshot(path)
	}
	if err != nil {
		return nil, fmt.Errorf("DNSBL snapshot %s: %w", path, err)
	}
	return s, nil
}

func checkSnapshotHeader(head []byte) error {
	if string(head[:len(snapshotMagic)]) != snapshotMagic {
		return errors.New("not a DNSBL snapshot")
	}
	if v := binary.BigEndian.Uint32(head[len(snapshotMagic):]); v != snapshotVersion && v != snapshotVersionWithoutDenyAllow {
		return fmt.Errorf("version %d, want %d or %d", v, snapshotVersionWithoutDenyAllow, snapshotVersion)
	}
	return nil
}

func decodeSnapshot(path string) (*snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	head := make([]byte, len(snapshotMagic)+4)
	if info.Size() < int64(len(head))+16 {
		return nil, errors.New("truncated")
	}
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, err
	}
	if err := checkSnapshotHeader(head); err != nil {
		return nil, err
	}
	h := xxh3.New128()
	h.Write(head)
	streamLen := info.Size() - int64(len(head)) - 16
	r := bufio.NewReaderSize(io.TeeReader(io.LimitReader(f, streamLen), h), 1<<20)
	dec := gob.NewDecoder(r)
	seed := newHashSeed()
	s, hdr, err := decodeTables(dec, streamLen, seed)
	if err != nil {
		return nil, err
	}
	headers := map[*snapshot]snapshotHeader{s: hdr}
	for _, l := range hdr.Layers {
		if s.layers == nil {
			s.layers = map[string]*snapshot{}
		}
		s.layers[l.ID] = nil
		if !l.Bypass {
			layer, lhdr, err := decodeTables(dec, streamLen, seed)
			if err != nil {
				return nil, fmt.Errorf("the Group Policy %s: %w", l.ID, err)
			}
			layer.policyID, layer.off, layer.ownWhiteDB = l.ID, l.Off, layer.whiteDB
			s.layers[l.ID], headers[layer] = layer, lhdr
		}
	}
	if _, err := r.ReadByte(); err == nil {
		return nil, errors.New("data after the snapshot")
	} else if err != io.EOF {
		return nil, err
	}
	sum := make([]byte, 16)
	if _, err := io.ReadFull(f, sum); err != nil {
		return nil, err
	}
	if want := h.Sum128().Bytes(); !bytes.Equal(sum, want[:]) {
		return nil, errors.New("digest mismatch")
	}
	for part, hdr := range headers {
		if err := part.takeHeader(hdr); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// decodeTables reads what encodeTables wrote: the tables of one snapshot, and its header, whose own rows takeHeader adds once the
// digest is verified.
func decodeTables(dec *gob.Decoder, streamLen int64, seed maphash.Seed) (*snapshot, snapshotHeader, error) {
	var hdr snapshotHeader
	if err := dec.Decode(&hdr); err != nil {
		return nil, hdr, err
	}
	// Each record takes at least a byte: a count past the stream's length is a damaged header. A count only sizes a capacity hint
	// up to one chunk, so a damaged header costs no allocation before the digest refuses it.
	for _, n := range []int{hdr.Blocks, hdr.Data, hdr.Zone, hdr.White, hdr.Top1m, hdr.SafeSearch, hdr.Spared} {
		if n < 0 || int64(n) > streamLen {
			return nil, hdr, errors.New("a table's record count exceeds the file")
		}
	}
	s := newSnapshot()
	hashes := newNameHashes(seed)
	s.hashes = hashes
	s.importantRules, s.builtinLogFlag = hdr.ImportantRules, hdr.BuiltinLogFlag
	s.clients = hdr.Clients
	s.tldAllowBuilt, s.idnCnameBuilt = hdr.TLDAllow, hdr.IDNCname
	s.carryRuntime, s.freshSafeSearch = true, true
	blocks := make([]*blockEntry, 0, min(hdr.Blocks, snapshotChunk))
	err := records(dec, hdr.Blocks, func(fb []fileBlock) error {
		for _, b := range fb {
			at := func(ref int) (*blockEntry, error) {
				if ref < 0 || ref > len(blocks) {
					return nil, errors.New("a payload names one that is not before it")
				}
				if ref == 0 {
					return nil, nil
				}
				return blocks[ref-1], nil
			}
			fallback, err := at(b.Fallback)
			if err != nil {
				return err
			}
			apex, err := at(b.Apex)
			if err != nil {
				return err
			}
			e := &blockEntry{log: b.Log, index: b.Index, band: b.Band, important: b.Important, groupOwner: b.GroupOwner,
				groupOrigin: b.GroupOrigin, hasGroupOwner: b.HasGroupOwner, hasGroupOrigin: b.HasGroupOrigin, hasTop1m: b.HasTop1m,
				subdomainsOnly: b.SubdomainsOnly, top1mFallback: fallback, apex: apex, regex: b.Regex, denyAllow: b.DenyAllow}
			if b.Top1m {
				e.top1mHashes = hashes
			}
			blocks = append(blocks, e)
		}
		return nil
	})
	if err != nil {
		return nil, hdr, err
	}
	hashes.blocks = blocks
	keyed := func(n int, table map[uint64]uint32) error {
		return records(dec, n, func(fk []fileKeyed) error {
			for _, k := range fk {
				if k.Block < 0 || k.Block >= len(blocks) {
					return errors.New("a key names no payload")
				}
				if err := hashes.add(table, k.Key, k.Block); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := keyed(hdr.Data, hashes.data); err != nil {
		return nil, hdr, err
	}
	if err := keyed(hdr.Zone, hashes.zone); err != nil {
		return nil, hdr, err
	}
	allows := map[whiteEntry]int{} // equal entries once, as the payloads are
	if err := records(dec, hdr.White, func(fw []fileWhite) error {
		for _, e := range fw {
			entry := whiteEntry{legacy: e.Legacy, wildcard: e.Wildcard, important: e.Important, band: e.Band, hasBand: e.HasBand,
				index: e.Index, hasIndex: e.HasIndex, wildcardBand: e.WildcardBand}
			index, held := allows[entry]
			if !held {
				index = len(hashes.allows)
				allows[entry], hashes.allows = index, append(hashes.allows, entry)
			}
			if err := hashes.add(hashes.white, e.Key, index); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, hdr, err
	}
	if err := records(dec, hdr.Top1m, func(names []string) error {
		for _, name := range names {
			hashes.top1m[maphash.String(seed, name)] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, hdr, err
	}
	s.safeSearchDB = nil
	if hdr.HasSafeSearch {
		s.safeSearchDB = make(map[string]safeSearchEntry, min(hdr.SafeSearch, snapshotChunk))
	}
	if err := records(dec, hdr.SafeSearch, func(fs []fileSafeSearch) error {
		if s.safeSearchDB == nil {
			return errors.New("SafeSearch rows where Core published none")
		}
		for _, e := range fs {
			s.safeSearchDB[e.Host] = safeSearchEntry{a: e.A, aaaa: e.AAAA, list: e.List}
		}
		return nil
	}); err != nil {
		return nil, hdr, err
	}
	if err := keyed(hdr.Spared, hashes.spared); err != nil {
		return nil, hdr, err
	}
	return s, hdr, nil
}

// takeHeader fills s with the rows its header holds, each regex compiled.
func (s *snapshot) takeHeader(hdr snapshotHeader) error {
	for _, name := range hdr.NoAAAA {
		domain, wildcard := strings.CutPrefix(name, ".")
		s.noAAAADB[domain] = wildcard
	}
	for index, fg := range hdr.FeedGroups {
		s.feedGroupIndexDB[index] = feedGroup{fg[0], fg[1]}
	}
	for i, dst := range []*regexDB{s.regexDB, s.allowRegexDB, s.userRegexDB, s.userAllowRegexDB} {
		for _, row := range hdr.Regex[i] {
			entry := &regexEntry{important: row.Important, band: row.Band, groupOwner: row.GroupOwner, groupOrigin: row.GroupOrigin, log: row.Log,
				denyAllow: row.DenyAllow}
			if strings.HasPrefix(row.Pattern, "|") {
				entry.mask = newNameMask(row.Pattern)
				dst.set(row.Name, entry)
				continue
			}
			// A rule is stored with REGEX_SERVED_FLAGS; a file written before every served rule crossed newlines stores (?i),
			// and its rule serves as one built now does. A rule over a cap of its program is dropped and logged, compiled once
			// at most; the rest loads. A rule stored with neither, which the build never writes, refuses the file.
			inner, served := strings.CutPrefix(row.Pattern, regexrules.REGEX_SERVED_FLAGS)
			if !served {
				inner, served = strings.CutPrefix(row.Pattern, "(?i)")
			}
			if !served {
				return fmt.Errorf("regex %s: stored with neither %s nor (?i)", row.Name, regexrules.REGEX_SERVED_FLAGS)
			}
			re, err := compileRegexText(inner, false)
			var over *regexrules.OverBound
			switch {
			case errors.As(err, &over):
				pyStderr(fmt.Sprintf("[pfBlockerNG]: dropping snapshot regex %s pattern [ %s ] (%v)\n", row.Name,
					regexrules.Excerpt(row.Pattern), err))
				continue
			case err != nil:
				return fmt.Errorf("regex %s: %w", row.Name, err)
			}
			entry.re = re
			dst.set(row.Name, entry)
		}
	}
	for _, r := range hdr.Rejects {
		buckets := make(map[string]int, len(r.Buckets))
		for _, b := range r.Buckets {
			buckets[b.Name] = b.Count
		}
		s.rejects[[2]string{r.Feed, r.Group}] = buckets
	}
	p := hdr.PSL
	s.pslRules = pslRules{icannExact: p[0], icannWildcard: p[1], icannException: p[2], privateExact: p[3], privateWildcard: p[4],
		privateException: p[5], cachedIndex: new(atomic.Pointer[[2]pslSets])}
	return nil
}

// records decodes the n records of a chunked table, handing each chunk to fill.
func records[T any](dec *gob.Decoder, n int, fill func([]T) error) error {
	for n > 0 {
		var chunk []T
		if err := dec.Decode(&chunk); err != nil {
			return err
		}
		if len(chunk) == 0 || len(chunk) > min(n, snapshotChunk) {
			return errors.New("a chunk does not match its table's count")
		}
		if err := fill(chunk); err != nil {
			return err
		}
		n -= len(chunk)
	}
	return nil
}
