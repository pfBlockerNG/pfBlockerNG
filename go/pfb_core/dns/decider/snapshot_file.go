// The DNSBL snapshot file (issue #4303, slice B-b; issue #6885): the Update worker builds the decider's snapshot from the DNSBL set it
// published and the Update's dns and policy/dnsbl settings, in memory, and writes it to one file; Core maps it read-only (slice B-c).
//
// The file is the magic, a big-endian uint32 version (4), the streamed vellum maps of the listed names (Baseline's five, then each
// non-bypass Group Policy's five in fileLayers order), the gob stream of snapshotHeaders, a 32-byte footer (big-endian metaOffset,
// metaLength, and a 16-byte xxh3-128 digest covering the gob metadata plus metaOffset and metaLength), and the 16-byte xxh3-128 digest
// of everything before the trailer. Core maps the file via mmap-go, verifies header, footer, and the metadata+footer digest
// synchronously before answering, opens each vellum slice in place, serves immediately, and verifies the full-file xxh3-128 digest by
// reading the file in the background (falling back to .previous or SERVFAIL on mismatch). One input gives the same bytes. A regex is
// stored as its text and compiled again on load.
//
// The file holds the DNSBL tables, SafeSearch and the TLD Allow, IDN Blocking and CNAME Validation settings the build used
// (fileTLDAllow, fileIDNCname), and of Baseline not what the settings decide at query time (the Group Policy bypass, statistics), which
// the loader leaves at newSnapshot's defaults and the module composes from Core's settings (snapshot_host.go).
package decider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/blevesearch/mmap-go"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/abprule"
	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

const (
	snapshotMagic = "pfbDNSBL"
	// snapshotVersion changes with the stream's shape or meaning: a file of another version is refused.
	snapshotVersion    = 4
	snapshotHead       = int64(len(snapshotMagic) + 4)
	snapshotFooterSpan = int64(16) // big-endian metaOffset (uint64) + metaLength (uint64)
	snapshotDigestSize = int64(16) // XXH3-128 digest size (metadata digest and full-file trailer)
	snapshotFooterSize = snapshotFooterSpan + snapshotDigestSize
	snapshotMinSize    = snapshotHead + snapshotFooterSize + snapshotDigestSize
	verifyChunkBytes   = 1 << 20 // 1 MiB chunks so background digest verification cancels promptly
)

// fileMap is the byte span of one streamed Vellum index inside the snapshot file.
type fileMap struct {
	Offset int64
	Length int64
}

// snapshotBacking owns the read-only mmap and file descriptor of one opened snapshot base.
// compose() shares one backing across settings and unlock overlays; Unmap and Close run only
// when the last active reference (base, live snapshot, in-flight query, or verifier) drops.
type snapshotBacking struct {
	refs     atomic.Int64
	verified atomic.Bool
	file     *os.File
	mapped   mmap.MMap
	path     string
}

func (b *snapshotBacking) retain() {
	if b == nil {
		return
	}
	if b.refs.Add(1) <= 1 {
		panic("decider: retained released snapshot backing")
	}
}

func (b *snapshotBacking) release() {
	if b == nil {
		return
	}
	if b.refs.Add(-1) == 0 {
		b.close()
	}
}

func (b *snapshotBacking) close() {
	if b.mapped != nil {
		_ = b.mapped.Unmap()
		b.mapped = nil
	}
	if b.file != nil {
		_ = b.file.Close()
		b.file = nil
	}
}

// verifyDigest verifies the full-file XXH3-128 trailer by reading b.file in cancellable chunks (never walking b.mapped),
// so storage I/O errors return ordinary Go errors instead of faulting the verifier goroutine.
func (b *snapshotBacking) verifyDigest(ctx context.Context) error {
	if b == nil || b.file == nil || int64(len(b.mapped)) < snapshotMinSize {
		return errors.New("truncated")
	}
	bodyLen := int64(len(b.mapped)) - snapshotDigestSize
	h := xxh3.New128()
	buf := make([]byte, verifyChunkBytes)
	for off := int64(0); off < bodyLen; {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := buf[:min(int64(len(buf)), bodyLen-off)]
		n, err := b.file.ReadAt(chunk, off)
		if n > 0 {
			_, _ = h.Write(chunk[:n])
			off += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && off == bodyLen {
				break
			}
			return err
		}
	}
	var want [snapshotDigestSize]byte
	if _, err := b.file.ReadAt(want[:], bodyLen); err != nil {
		return err
	}
	got := h.Sum128().Bytes()
	if !bytes.Equal(got[:], want[:]) {
		return errors.New("digest mismatch")
	}
	return nil
}

// isFaultPanic reports whether a recovered panic value came from a memory fault (e.g. SIGBUS with SetPanicOnFault).
func isFaultPanic(r any) bool {
	if _, ok := r.(interface{ Addr() uintptr }); ok {
		return true
	}
	if err, ok := r.(error); ok {
		return strings.Contains(err.Error(), "unexpected fault address")
	}
	return false
}

// snapshotTotalRAM is the RAM the worker's gate measures; a test's seam.
var snapshotTotalRAM = totalPhysicalRAM

// snapshotHeader is a part of the stream: all of a snapshot's tables and the byte spans of its streamed maps.
type snapshotHeader struct {
	Maps           [5]fileMap // byte offset and length of each map, in the order of nameTables.fileMaps; Length==0: none
	Blocks         []fileBlock
	Allows         []fileWhite
	SafeSearch     []fileSafeSearch
	HasSafeSearch  bool // false: Core published no SafeSearch table
	ImportantRules bool
	BuiltinLogFlag string
	FeedGroups     [][2]string    // by index
	Regex          [4][]fileRegex // block, allow, user block, user allow
	Rejects        []fileReject
	PSL            [6][]string // icann exact, wildcard, exception; private exact, wildcard, exception
	TLDAllow       fileTLDAllow
	IDNCname       fileIDNCname
	Clients        []byte      // Policies.Clients; nil in a layer's own header
	Layers         []fileLayer // none in a layer's own header
	NoAAAA         []string    // the names of the sources on No AAAA, with a leading dot for all below one too
}

// fileTLDAllow and fileIDNCname are the settings a query reads that wait for the next Update, as the build had them (issues #4806,
// #4828).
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

// recordSettings has s carry set as the settings it was built with.
func (s *snapshot) recordSettings(set *pfbSettings) {
	s.tldAllowBuilt = fileTLDAllow{On: set.tldAllow, TLDs: set.tldAllowList, AllowPrivate: set.pslAllowPrivate}
	s.idnCnameBuilt = fileIDNCname{IDN: set.idnMode, BlockMalicious: set.pythonIdnBlockMalicious,
		EscalateSuspicious: set.pythonIdnEscalateSuspicious, Cname: set.pythonCname}
}

// fileBlock is a blockEntry; Fallback and Apex are 1 + the index of an earlier fileBlock, 0 for none.
type fileBlock struct {
	DenyAllow                                                                 []string
	Log                                                                       string
	Index, Band                                                               int
	Important, HasGroupOwner, HasGroupOrigin, Top1m, HasTop1m, SubdomainsOnly bool // Top1m: the entry holds the TOP1M set
	GroupOwner, GroupOrigin                                                   string
	Fallback, Apex                                                            int
	Regex                                                                     bool
	Served                                                                    bool // an exact or a wildcard name gives it
}

// fileWhite is a whiteEntry.
type fileWhite struct {
	Legacy, Wildcard, Important, HasBand, HasIndex bool
	Band, Index, WildcardBand                      int
}

type fileRegex struct {
	DenyAllow               []string
	Name, Pattern           string // Pattern: the compiled program's text
	Important               bool
	Band                    int
	GroupOwner, GroupOrigin string
	Log                     string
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
	builds, clients, layerIDs, err := gatedBuilds(set, dns, policy, policies)
	if err != nil {
		return 0, err
	}
	// Release local references to caller inputs once gatedBuilds has copied what it needs.
	set, policies = dnsbl.Set{}, nil

	// Order Group Policy layers deterministically by ID so each layer can be built and streamed one at a time.
	buildByID := make(map[string]*gatedBuild, len(builds)-1)
	for i := 1; i < len(builds); i++ {
		buildByID[builds[i].ID] = &builds[i]
	}
	ids := sortedMapKeys(layerIDs)
	fileLayers := make([]fileLayer, 0, len(ids))
	for _, id := range ids {
		b := buildByID[id]
		layer := fileLayer{ID: id, Bypass: b == nil}
		if b != nil {
			layer.Off = b.Off
		}
		fileLayers = append(fileLayers, layer)
	}

	var rc regexCounter
	if err := writeSnapshotAtomic(path, func(out io.Writer) (int64, error) {
		return encodeSnapshotStream(out, 1+len(buildByID), func(cw *countWriter, addHeader func(snapshotHeader)) error {
			base, err := cappedSnapshot(builds[0].Set, builds[0].settings)
			builds[0].Set = dnsbl.Set{}
			if err != nil {
				return builds[0].fault(err)
			}
			base.top1m = nil // it permits only in a policy
			base.clients = clients
			rc.addBase(base)
			baseHdr, err := streamTables(cw, base, fileLayers, true)
			base = nil
			if err != nil {
				return err
			}
			addHeader(baseHdr)

			for _, fl := range fileLayers {
				if fl.Bypass {
					continue
				}
				b := buildByID[fl.ID]
				s, err := cappedSnapshot(b.Set, b.settings)
				b.Set = dnsbl.Set{}
				if err != nil {
					return b.fault(err)
				}
				s.policyID, s.off = b.ID, b.Off
				rc.addLayer(s)
				hdr, err := streamTables(cw, s, nil, true)
				s = nil
				if err != nil {
					return fmt.Errorf("the Group Policy %s: %w", fl.ID, err)
				}
				addHeader(hdr)
			}
			return nil
		})
	}); err != nil {
		return 0, err
	}
	return rc.n, nil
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

// caught has a panic of a snapshot's build or load be its error.
func caught(err *error) {
	if v := recover(); v != nil {
		*err = fmt.Errorf("the DNSBL snapshot panicked: %v", v)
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
	dataHint, zoneHint, whiteHint := estimateTableHints(set.Feeds)
	top1mHint := 0
	if set.Top1mEnabled {
		top1mHint = len(set.Top1m)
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
		dataHint:             dataHint,
		zoneHint:             zoneHint,
		whiteHint:            whiteHint,
		top1mHint:            top1mHint,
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

// countWriter tracks bytes written and retains the first write error so short or dropped writes cannot succeed silently.
type countWriter struct {
	w   io.Writer
	n   int64
	err error
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	if err != nil {
		c.err = err
	}
	return n, err
}

// tableHintSampleRows is the maximum number of evenly spaced rows sampled per feed to pre-size build() maps.
const tableHintSampleRows = 64

// estimateTableHints estimates dataDB, zoneDB and whiteDB initial capacities from unique feed bodies so large
// builds avoid mid-build SwissTable rehashes without over-allocating empty or tiny tables.
func estimateTableHints(feeds []dnsbl.Feed) (dataHint, zoneHint, whiteHint int) {
	// Last feed per name supplies the body read by build().
	type feedBody struct {
		mode    string
		content string
		rows    []string
	}
	byName := make(map[string]feedBody, len(feeds))
	for _, f := range feeds {
		byName[f.Name] = feedBody{mode: f.Mode, content: f.Content, rows: f.Rows}
	}
	for _, b := range byName {
		n := len(b.rows)
		if n == 0 || b.content == "regex" {
			continue
		}
		if b.content == "tlds" {
			if b.mode == "permit" {
				whiteHint += n
			} else {
				zoneHint += n
			}
			continue
		}
		sampleN := min(n, tableHintSampleRows)
		var d, z, w int
		for k := range sampleN {
			line := strings.TrimSpace(b.rows[k*n/sampleN])
			if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
				continue
			}
			if b.mode == "permit" {
				w++
			} else if strings.HasPrefix(line, "@@") {
				w++
			} else if strings.HasPrefix(line, "||") || strings.HasPrefix(line, ".") {
				z++
			} else {
				d++
			}
		}
		dataHint += n * d / sampleN
		zoneHint += n * z / sampleN
		whiteHint += n * w / sampleN
	}
	return dataHint, zoneHint, whiteHint
}

// sortedMapKeys collects all keys of m into a single pre-sized slice and sorts them in place.
func sortedMapKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// writeSnapshotFile writes s to path through path.tmp, synced and renamed over path, whose file stays as the previous one (keepPrevious):
// a failure or a panic leaves path as it was and removes path.tmp. A leftover path.tmp is truncated. The name is fixed: only one Update worker runs at a time, under
// the Update lock.
func writeSnapshotFile(path string, s *snapshot) error {
	return writeSnapshotAtomic(path, func(out io.Writer) (int64, error) {
		return encodeSnapshotLen(out, s)
	})
}

func writeSnapshotAtomic(path string, encode func(io.Writer) (int64, error)) (err error) {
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
	written, err := encode(f)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() != written {
		return fmt.Errorf("DNSBL snapshot short write: file size %d, expected %d", info.Size(), written)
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

// encodeSnapshotLen streams the v4 snapshot (header, Vellum indexes, gob metadata, 32-byte footer with metadata digest,
// and 16-byte full-file XXH3-128 trailer) to out and returns the exact total byte count written.
func encodeSnapshotLen(out io.Writer, s *snapshot) (int64, error) {
	return encodeSnapshotStream(out, 1+len(s.layers), func(cw *countWriter, addHeader func(snapshotHeader)) error {
		layers := s.fileLayers()
		baseHdr, err := streamTables(cw, s, layers, false)
		if err != nil {
			return err
		}
		addHeader(baseHdr)
		for _, l := range layers {
			if !l.Bypass {
				hdr, err := streamTables(cw, s.layers[l.ID], nil, false)
				if err != nil {
					return fmt.Errorf("the Group Policy %s: %w", l.ID, err)
				}
				addHeader(hdr)
			}
		}
		return nil
	})
}

func encodeSnapshotStream(out io.Writer, headerCap int, stream func(cw *countWriter, addHeader func(snapshotHeader)) error) (int64, error) {
	h := xxh3.New128()
	bw := bufio.NewWriterSize(io.MultiWriter(out, h), 1<<20)
	cw := &countWriter{w: bw}
	if _, err := io.WriteString(cw, snapshotMagic); err != nil {
		return 0, err
	}
	if err := binary.Write(cw, binary.BigEndian, uint32(snapshotVersion)); err != nil {
		return 0, err
	}
	headers := make([]snapshotHeader, 0, headerCap)
	if err := stream(cw, func(hdr snapshotHeader) { headers = append(headers, hdr) }); err != nil {
		return 0, err
	}
	metaOffset := cw.n
	metaHash := xxh3.New128()
	metaWriter := io.MultiWriter(cw, metaHash)
	enc := gob.NewEncoder(metaWriter)
	for i := range headers {
		if err := enc.Encode(headers[i]); err != nil {
			return 0, err
		}
	}
	metaLength := cw.n - metaOffset
	if metaLength <= 0 {
		return 0, errors.New("empty snapshot metadata")
	}
	if err := binary.Write(metaWriter, binary.BigEndian, [2]uint64{uint64(metaOffset), uint64(metaLength)}); err != nil {
		return 0, err
	}
	metaSum := metaHash.Sum128().Bytes()
	if _, err := cw.Write(metaSum[:]); err != nil {
		return 0, err
	}
	bodyLen := cw.n
	if err := bw.Flush(); err != nil {
		return 0, err
	}
	if cw.err != nil {
		return 0, cw.err
	}
	sum := h.Sum128().Bytes()
	n, err := out.Write(sum[:])
	if err != nil {
		return 0, err
	}
	if int64(n) != snapshotDigestSize {
		return 0, io.ErrShortWrite
	}
	return bodyLen + snapshotDigestSize, nil
}

// fileLayers are the Group Policies of s, in the file's order.
func (s *snapshot) fileLayers() (layers []fileLayer) {
	for _, id := range sortedMapKeys(s.layers) {
		layer := fileLayer{ID: id, Bypass: s.layers[id] == nil}
		if !layer.Bypass {
			layer.Off = s.layers[id].off
		}
		layers = append(layers, layer)
	}
	return layers
}

// streamTables streams s's five Vellum maps directly to cw and returns s's snapshotHeader recording each map's byte span.
// When release is true, each map is cleared from s immediately after its Vellum map is streamed so GC can reclaim it before
// the next map or Group Policy layer is processed. Every zone that holds a TOP1M set must hold the same one, as build() gives them.
func streamTables(cw *countWriter, s *snapshot, layers []fileLayer, release bool) (hdr snapshotHeader, err error) {
	// The payloads, children before parents (the build's graph has no cycle), shared ones once.
	hdr = snapshotHeader{HasSafeSearch: s.safeSearchDB != nil, ImportantRules: s.importantRules, BuiltinLogFlag: s.builtinLogFlag,
		Clients: s.clients, TLDAllow: s.tldAllowBuilt, IDNCname: s.idnCnameBuilt, Layers: layers}
	index := map[*blockEntry]int{}
	top1m := s.top1m
	ref := func(e *blockEntry) int {
		if e == nil {
			return 0
		}
		return index[e] + 1
	}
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
			index[e] = len(hdr.Blocks)
			hdr.Blocks = append(hdr.Blocks, fileBlock{Log: e.log, Index: e.index, Band: e.band, Important: e.important, HasGroupOwner: e.hasGroupOwner,
				HasGroupOrigin: e.hasGroupOrigin, Top1m: e.top1m != nil, HasTop1m: e.hasTop1m, SubdomainsOnly: e.subdomainsOnly,
				GroupOwner: e.groupOwner, GroupOrigin: e.groupOrigin, Fallback: ref(e.top1mFallback), Apex: ref(e.apex), Regex: e.regex, DenyAllow: e.denyAllow})
			stack = stack[:len(stack)-1]
		}
		return nil
	}
	mapIdx := 0
	keep := func(names []string, number func(name string) int) error {
		if len(names) == 0 {
			mapIdx++
			return nil
		}
		start := cw.n
		if err := writeNameMap(cw, names, number); err != nil {
			return err
		}
		if cw.err != nil {
			return cw.err
		}
		length := cw.n - start
		if length <= 0 {
			return errors.New("non-empty Vellum map wrote zero bytes")
		}
		hdr.Maps[mapIdx] = fileMap{Offset: start, Length: length}
		mapIdx++
		return nil
	}
	dbs := []*map[string]*blockEntry{&s.dataDB, &s.zoneDB, &s.top1mSpared}
	for i, dbPtr := range dbs {
		db := *dbPtr
		names := sortedMapKeys(db)
		for _, name := range names {
			if err := add(db[name]); err != nil {
				return snapshotHeader{}, err
			}
			if i < 2 {
				hdr.Blocks[index[db[name]]].Served = true
			}
		}
		if err := keep(names, func(name string) int { return index[db[name]] }); err != nil {
			return snapshotHeader{}, err
		}
		if release {
			*dbPtr = nil
		}
	}
	allows := map[whiteEntry]int{} // equal entries once, as the payloads are
	if err := keep(sortedMapKeys(s.whiteDB), func(name string) int {
		e := s.whiteDB[name]
		at, held := allows[e]
		if !held {
			at = len(hdr.Allows)
			allows[e] = at
			hdr.Allows = append(hdr.Allows, fileWhite{e.legacy, e.wildcard, e.important, e.hasBand, e.hasIndex, e.band, e.index, e.wildcardBand})
		}
		return at
	}); err != nil {
		return snapshotHeader{}, err
	}
	if release {
		s.whiteDB = nil
	}
	if err := keep(sortedMapKeys(top1m), func(string) int { return 0 }); err != nil {
		return snapshotHeader{}, err
	}
	if release {
		s.top1m = nil
		top1m = nil
	}
	hdr.FeedGroups = make([][2]string, len(s.feedGroupIndexDB))
	for i, fg := range s.feedGroupIndexDB {
		if i < 0 || i >= len(hdr.FeedGroups) {
			return snapshotHeader{}, fmt.Errorf("feed/group index %d is not dense", i)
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
		for _, name := range sortedMapKeys(s.rejects[key]) {
			r.Buckets = append(r.Buckets, fileBucket{name, s.rejects[key][name]})
		}
		hdr.Rejects = append(hdr.Rejects, r)
	}
	r := s.pslRules
	hdr.PSL = [6][]string{r.icannExact, r.icannWildcard, r.icannException, r.privateExact, r.privateWildcard, r.privateException}
	for _, name := range sortedMapKeys(s.noAAAADB) {
		if s.noAAAADB[name] {
			name = "." + name
		}
		hdr.NoAAAA = append(hdr.NoAAAA, name)
	}
	for _, host := range sortedMapKeys(s.safeSearchDB) {
		e := s.safeSearchDB[host]
		hdr.SafeSearch = append(hdr.SafeSearch, fileSafeSearch{host, e.a, e.aaaa, e.list})
	}
	return hdr, nil
}

// LegacySnapshot returns the older snapshot that requires a rebuild. If the current file
// is missing or damaged, the previous file may be what the old Core is serving.
func LegacySnapshot(path string) string {
	version := snapshotVersionAt(path)
	if version > 0 && version < snapshotVersion {
		return path
	}
	previous := path + previousSuffix
	if old := snapshotVersionAt(previous); old > 0 && old < snapshotVersion {
		// A damaged version field may look current or newer. Keep any intact
		// current or newer file, without decoding it.
		if version == 0 || verify(path, nil, 0) != nil {
			return previous
		}
	}
	return ""
}

func snapshotVersionAt(path string) uint32 {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < snapshotHead+16 {
		return 0
	}
	var head [snapshotHead]byte
	version, _ := readSnapshotVersion(f, head[:])
	return version
}

func readSnapshotVersion(in io.Reader, head []byte) (uint32, error) {
	if _, err := io.ReadFull(in, head); err != nil {
		return 0, err
	}
	if string(head[:len(snapshotMagic)]) != snapshotMagic {
		return 0, errors.New("not a DNSBL snapshot")
	}
	return binary.BigEndian.Uint32(head[len(snapshotMagic):]), nil
}

// verify checks the magic, the version (unless wantVersion is zero) and the digest of the snapshot at path, and reads all of it into whole unless that is nil.
func verify(path string, whole *bytes.Buffer, wantVersion uint32) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	head := make([]byte, snapshotHead)
	if info.Size() < snapshotHead+16 {
		return errors.New("truncated")
	}
	v, err := readSnapshotVersion(f, head)
	if err != nil {
		return err
	}
	if wantVersion != 0 && v != wantVersion {
		return fmt.Errorf("version %d, want %d", v, wantVersion)
	}
	h := xxh3.New128()
	var out io.Writer = h
	if whole != nil {
		whole.Grow(int(info.Size()))
		out = io.MultiWriter(h, whole)
	}
	out.Write(head)
	if n, err := io.CopyBuffer(out, io.LimitReader(f, info.Size()-snapshotHead-16), make([]byte, 1<<20)); err != nil {
		return err
	} else if n != info.Size()-snapshotHead-16 {
		return errors.New("truncated")
	}
	sum := make([]byte, 16)
	if _, err := io.ReadFull(f, sum); err != nil {
		return err
	}
	if want := h.Sum128().Bytes(); !bytes.Equal(sum, want[:]) {
		return errors.New("digest mismatch")
	}
	return nil
}

// loadSnapshotFile maps the snapshot at path read-only via mmap-go, validates header, footer, metadata, and Vellum map
// bounds, and opens each Vellum index in place without blocking on a full-file hash scan. The caller owns the returned
// snapshotBacking reference and verifies the XXH3-128 digest in the background.
func loadSnapshotFile(path string) (s *snapshot, err error) {
	defer func() {
		if err != nil {
			s = nil
			err = fmt.Errorf("DNSBL snapshot %s: %w", path, err)
		}
	}()
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("not a regular file")
	}
	if info.Size() < snapshotMinSize {
		_ = f.Close()
		return nil, errors.New("truncated")
	}
	mapped, err := mmap.Map(f, mmap.RDONLY, 0)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if int64(len(mapped)) != info.Size() {
		_ = mapped.Unmap()
		_ = f.Close()
		return nil, errors.New("mapped size mismatch")
	}
	backing := &snapshotBacking{file: f, mapped: mapped, path: path}
	backing.refs.Store(1)
	defer func() {
		if err != nil {
			backing.release()
		}
	}()
	s, err = decodeMappedSnapshot(mapped)
	if err != nil {
		return nil, err
	}
	s.backing = backing
	return s, nil
}

// decodeMappedSnapshot validates the v4 header, footer, gob metadata, and map spans inside mapped and opens each Vellum index in place.
func decodeMappedSnapshot(mapped []byte) (s *snapshot, err error) {
	prevFault := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(prevFault)
	defer func() {
		if err != nil {
			s = nil
		}
	}()
	defer caught(&err)
	if int64(len(mapped)) < snapshotMinSize {
		return nil, errors.New("truncated")
	}
	if string(mapped[:len(snapshotMagic)]) != snapshotMagic {
		return nil, errors.New("not a DNSBL snapshot")
	}
	if v := binary.BigEndian.Uint32(mapped[len(snapshotMagic):snapshotHead]); v != snapshotVersion {
		return nil, fmt.Errorf("version %d, want %d", v, snapshotVersion)
	}
	footerStart := uint64(len(mapped)) - uint64(snapshotDigestSize) - uint64(snapshotFooterSize)
	metaOffset := binary.BigEndian.Uint64(mapped[footerStart : footerStart+8])
	metaLength := binary.BigEndian.Uint64(mapped[footerStart+8 : footerStart+16])
	if metaOffset < uint64(snapshotHead) || metaOffset > footerStart || metaLength == 0 || metaLength != footerStart-metaOffset {
		return nil, errors.New("invalid snapshot footer")
	}
	metaDigestStart := footerStart + uint64(snapshotFooterSpan)
	gotMetaSum := xxh3.Hash128(mapped[metaOffset:metaDigestStart]).Bytes()
	if !bytes.Equal(gotMetaSum[:], mapped[metaDigestStart:metaDigestStart+uint64(snapshotDigestSize)]) {
		return nil, errors.New("metadata digest mismatch")
	}
	stream := bytes.NewReader(mapped[metaOffset : metaOffset+metaLength])
	dec := gob.NewDecoder(stream)
	type part struct {
		s    *snapshot
		maps [5]fileMap
	}
	var parts []part
	var layers []fileLayer
	read := func() (*snapshot, error) {
		var hdr snapshotHeader
		if err := dec.Decode(&hdr); err != nil {
			return nil, err
		}
		s := newSnapshot()
		if s.listed, err = hdr.names(); err != nil {
			return nil, err
		}
		if parts = append(parts, part{s, hdr.Maps}); len(parts) == 1 {
			layers = hdr.Layers
		}
		return s, s.takeHeader(hdr)
	}
	if s, err = read(); err != nil {
		return nil, err
	}
	for _, l := range layers {
		if s.layers == nil {
			s.layers = map[string]*snapshot{}
		}
		if s.layers[l.ID] = nil; l.Bypass {
			continue
		}
		layer, err := read()
		if err != nil {
			return nil, fmt.Errorf("the Group Policy %s: %w", l.ID, err)
		}
		layer.policyID, layer.off, layer.ownWhiteDB = l.ID, l.Off, layer.whiteDB
		s.layers[l.ID] = layer
	}
	if stream.Len() != 0 {
		return nil, errors.New("data after the snapshot metadata")
	}
	pos := snapshotHead
	for _, p := range parts {
		for i, table := range p.s.listed.fileMaps() {
			span := p.maps[i]
			if span.Length == 0 {
				if span.Offset != 0 {
					return nil, errors.New("empty map has non-zero offset")
				}
				continue
			}
			if span.Length < 0 || span.Offset != pos || span.Offset > int64(metaOffset) || span.Length > int64(metaOffset)-span.Offset {
				return nil, errors.New("a map is out of bounds")
			}
			if err := table.open(mapped[span.Offset : span.Offset+span.Length : span.Offset+span.Length]); err != nil {
				return nil, err
			}
			pos += span.Length
		}
	}
	if pos != int64(metaOffset) {
		return nil, errors.New("unreferenced bytes before snapshot metadata")
	}
	return s, nil
}

// names are hdr's listed names without their maps: the payloads and the allows that those give.
func (hdr *snapshotHeader) names() (*nameTables, error) {
	l := &nameTables{blocks: make([]*blockEntry, 0, len(hdr.Blocks))}
	for _, b := range hdr.Blocks {
		if max(b.Fallback, b.Apex) > len(l.blocks) || min(b.Fallback, b.Apex) < 0 {
			return nil, errors.New("a payload names one that is not before it")
		}
		e := &blockEntry{log: b.Log, index: b.Index, band: b.Band, important: b.Important, groupOwner: b.GroupOwner,
			groupOrigin: b.GroupOrigin, hasGroupOwner: b.HasGroupOwner, hasGroupOrigin: b.HasGroupOrigin, hasTop1m: b.HasTop1m,
			subdomainsOnly: b.SubdomainsOnly, regex: b.Regex, denyAllow: b.DenyAllow}
		if b.Fallback > 0 {
			e.top1mFallback = l.blocks[b.Fallback-1]
		}
		if b.Apex > 0 {
			e.apex = l.blocks[b.Apex-1]
		}
		if b.Top1m {
			e.listed = l
		}
		if l.blocks = append(l.blocks, e); b.Served {
			l.served = append(l.served, e)
		}
	}
	for _, e := range hdr.Allows {
		l.allows = append(l.allows, whiteEntry{legacy: e.Legacy, wildcard: e.Wildcard, important: e.Important, band: e.Band, hasBand: e.HasBand,
			index: e.Index, hasIndex: e.HasIndex, wildcardBand: e.WildcardBand})
	}
	return l, nil
}

// takeHeader fills s with what hdr holds, each regex compiled.
func (s *snapshot) takeHeader(hdr snapshotHeader) error {
	s.importantRules, s.builtinLogFlag, s.clients = hdr.ImportantRules, hdr.BuiltinLogFlag, hdr.Clients
	s.tldAllowBuilt, s.idnCnameBuilt = hdr.TLDAllow, hdr.IDNCname
	s.carryRuntime, s.freshSafeSearch = true, true
	s.safeSearchDB = nil
	if hdr.HasSafeSearch {
		s.safeSearchDB = make(map[string]safeSearchEntry, len(hdr.SafeSearch))
		for _, e := range hdr.SafeSearch {
			s.safeSearchDB[e.Host] = safeSearchEntry{a: e.A, aaaa: e.AAAA, list: e.List}
		}
	}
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
			// A rule over a cap of its program is dropped and logged, compiled once at most; the rest loads.
			inner, served := strings.CutPrefix(row.Pattern, regexrules.REGEX_SERVED_FLAGS)
			if !served {
				return fmt.Errorf("regex %s: stored without %s", row.Name, regexrules.REGEX_SERVED_FLAGS)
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
