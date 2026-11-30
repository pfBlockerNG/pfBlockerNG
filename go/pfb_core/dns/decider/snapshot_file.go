// The DNSBL snapshot file (issue #4303, slice B-b): the Update worker builds the decider's snapshot from the DNSBL set it
// published and the Update's dns and policy/dnsbl settings, in memory, and writes it to one file; Core loads it (slice B-c).
//
// The file is the magic, a big-endian uint32 version, the gob of snapshotFile, and the xxh3-128 of all that before it. A file
// whose magic, version, digest or body does not read is refused whole, so the caller keeps the generation it serves. A regex
// is stored as its text and compiled again on load.
//
// The file holds the DNSBL tables and SafeSearch, not what the settings decide at query time (the TLD Allow roots, the PSL
// switches, noAAAA, the Group Policy bypass, statistics), which the loader leaves at newSnapshot's defaults.
package decider

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sync/atomic"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coreinput"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

const (
	snapshotMagic = "pfbDNSBL"
	// snapshotVersion changes with snapshotFile's shape or meaning: a file of another version is refused.
	snapshotVersion = 1
)

// snapshotFile is what the file stores of a snapshot. Every table is a slice, which gob decodes faster than a map.
type snapshotFile struct {
	DataKeys, ZoneKeys, WhiteKeys []string
	Data, Zone                    []fileBlock
	White                         []fileWhite
	FeedGroups                    [][2]string // by index
	Regex, AllowRegex, UserRegex  []fileRegex
	UserAllowRegex                []fileRegex
	ImportantRules                bool
	Rejects                       []fileReject
	PSL                           [6][]string // icann exact, wildcard, exception; private exact, wildcard, exception
	BuiltinLogFlag                string
	Top1m                         []string // the one TOP1M set the filtered zones share
	HasSafeSearch                 bool     // false: Core published no SafeSearch table
	SafeSearchHosts               []string
	SafeSearch                    [][4]string // a, aaaa, v4, v6
}

type fileBlock struct {
	Log                           string
	Index, Band                   int
	Important                     bool
	GroupOwner, GroupOrigin       string
	HasGroupOwner, HasGroupOrigin bool
	Top1m, HasTop1m               bool // Top1m: the entry holds the TOP1M set
	Top1mFallback                 *fileBlock
	SubdomainsOnly                bool
	Apex                          *fileBlock
}

type fileWhite struct {
	Legacy, Wildcard, Important, HasBand, HasIndex bool
	Band, Index                                    int
}

type fileRegex struct {
	Name, Pattern           string // Pattern: the compiled program's text
	Important               bool
	Band                    int
	GroupOwner, GroupOrigin string
}

type fileReject struct {
	Feed, Group string
	Buckets     map[string]int
}

// WriteSnapshot builds the decider's snapshot from set, the DNSBL set Publish published (its Result.Set), and the dns and
// policy/dnsbl settings of the same Update, and writes it to path. On any error path keeps the file it had.
func WriteSnapshot(path string, set dnsbl.Set, dns, policy map[string]any) error {
	settings, userRegex, err := settingsFromProjections(dns, policy)
	if err != nil {
		return err
	}
	s, err := snapshotFromSet(set, settings, userRegex)
	if err != nil {
		return err
	}
	return writeSnapshotFile(path, s)
}

// settingsFromProjections is the settings and the user regex the dns and policy/dnsbl projections give, read as init reads
// the pfb_unbound.ini the Core input writes from them.
func settingsFromProjections(dns, policy map[string]any) (*pfbSettings, *regexDB, error) {
	text, err := coreinput.SettingsIni(dns, policy)
	if err != nil {
		return nil, nil, err
	}
	config := newConfigParser()
	if err := config.readString(string(text), coreinput.IniFile); err != nil {
		return nil, nil, err
	}
	settings, tables := newModuleSettings(""), newSnapshot()
	if err := (&pfbUnbound{}).loadIniSettings(config, &settings, tables); err != nil {
		return nil, nil, err
	}
	return &settings, tables.userRegexDB, nil
}

// snapshotFromSet is the snapshot a reload builds from the files the Core input writes from set, with settings and the
// settings' user regex: its tables and SafeSearch.
func snapshotFromSet(set dnsbl.Set, settings *pfbSettings, userRegex *regexDB) (*snapshot, error) {
	build, err := buildFromSet(set, settings)
	if err != nil {
		return nil, err
	}
	s := composeSnapshot(build, userRegex)
	s.safeSearchDB, s.freshSafeSearch = nil, true
	if set.SafeSearch != nil {
		s.safeSearchDB = make(map[string]safeSearchEntry, len(set.SafeSearch))
		for _, row := range set.SafeSearch {
			s.safeSearchDB[row.Host] = safeSearchEntry{a: row.A, aaaa: row.AAAA, v4: row.V4, v6: row.V6}
		}
	}
	return s, nil
}

// buildFromSet is buildFromManifestDocument over set: the manifest the Core input writes from it, each feed's raw lines
// its body, TOP1M its rows, the PSL authority its text, and the settings dnsblConfigFromManifest reads.
func buildFromSet(set dnsbl.Set, settings *pfbSettings) (*buildResult, error) {
	if !slices.Contains([]string{"0", "1", "2", "3", "4", "5", "6"}, set.BuiltinLogFlag) {
		return nil, generationErrorf(`DNSBL builtin log flag must be one of "0".."6"`)
	}
	var rules pslRules
	privatePolicy, icannPolicy := settings.pslFeedPrivatePolicy, settings.pslFeedIcannPolicy
	if settings.pythonTldWildcard || settings.tldAllow || privatePolicy != "honor" || icannPolicy != "honor" {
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
		userWhitelist:        set.Whitelist,
		userUnlock:           set.Unlock,
		regexCap:             settings.regexCap,
		builtinLogFlag:       set.BuiltinLogFlag,
	}
	if set.TLDWildcard { // the manifest lists them only while TLD Wildcard is on
		config.tldWildcardBlacklist, config.tldWildcardExclusion = set.TLDBlacklist, set.TLDExclusions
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
			mode: mode, provenance: provenance, top1m: f.Top1m})
		bodies[f.Name] = f.Rows
	}
	top1m := lineSeq(nil)
	if set.Top1mEnabled {
		top1m = func(yield func(string, error) bool) {
			for _, line := range set.Top1m {
				if !yield(pyStrip(line), nil) { // as dnsblFixedTop1mLines reads the sidecar
					return
				}
			}
		}
	}
	return build(manifest, config, func(raw string) iter.Seq2[string, error] { return lineSeq(bodies[raw]) }, set.Top1mEnabled, top1m)
}

// writeSnapshotFile writes s to path through a synced file beside it, renamed over path: a failure leaves path as it was.
func writeSnapshotFile(path string, s *snapshot) error {
	file, err := toSnapshotFile(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	h := xxh3.New128()
	w := bufio.NewWriterSize(io.MultiWriter(tmp, h), 1<<20)
	w.WriteString(snapshotMagic)
	binary.Write(w, binary.BigEndian, uint32(snapshotVersion))
	err = gob.NewEncoder(w).Encode(file)
	if err == nil {
		err = w.Flush()
	}
	if err == nil {
		sum := h.Sum128().Bytes()
		_, err = tmp.Write(sum[:])
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

// loadSnapshotFile reads the snapshot path holds, its regex compiled. A file that does not verify is an error.
func loadSnapshotFile(path string) (*snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	header := len(snapshotMagic) + 4
	if len(data) < header+16 {
		return nil, fmt.Errorf("DNSBL snapshot %s: truncated", path)
	}
	if string(data[:len(snapshotMagic)]) != snapshotMagic {
		return nil, fmt.Errorf("DNSBL snapshot %s: not a DNSBL snapshot", path)
	}
	body := data[:len(data)-16]
	if sum := xxh3.Hash128(body).Bytes(); !bytes.Equal(sum[:], data[len(data)-16:]) {
		return nil, fmt.Errorf("DNSBL snapshot %s: digest mismatch", path)
	}
	if v := binary.BigEndian.Uint32(data[len(snapshotMagic):header]); v != snapshotVersion {
		return nil, fmt.Errorf("DNSBL snapshot %s: version %d, want %d", path, v, snapshotVersion)
	}
	var file snapshotFile
	r := bytes.NewReader(body[header:])
	if err := gob.NewDecoder(r).Decode(&file); err != nil {
		return nil, fmt.Errorf("DNSBL snapshot %s: %w", path, err)
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("DNSBL snapshot %s: data after the snapshot", path)
	}
	s, err := file.snapshot()
	if err != nil {
		return nil, fmt.Errorf("DNSBL snapshot %s: %w", path, err)
	}
	return s, nil
}

// toSnapshotFile is s as the file stores it. Every zone that holds a TOP1M set must hold the same one, as build() gives them.
func toSnapshotFile(s *snapshot) (*snapshotFile, error) {
	f := &snapshotFile{ImportantRules: s.importantRules, BuiltinLogFlag: s.builtinLogFlag, HasSafeSearch: s.safeSearchDB != nil}
	var top1m map[string]struct{}
	var block func(e *blockEntry) (*fileBlock, error)
	block = func(e *blockEntry) (*fileBlock, error) {
		if e == nil {
			return nil, nil
		}
		b := &fileBlock{Log: e.log, Index: e.index, Band: e.band, Important: e.important, GroupOwner: e.groupOwner,
			GroupOrigin: e.groupOrigin, HasGroupOwner: e.hasGroupOwner, HasGroupOrigin: e.hasGroupOrigin, HasTop1m: e.hasTop1m,
			SubdomainsOnly: e.subdomainsOnly, Top1m: e.top1m != nil}
		if b.Top1m {
			if top1m == nil {
				top1m = e.top1m
			} else if reflect.ValueOf(e.top1m).UnsafePointer() != reflect.ValueOf(top1m).UnsafePointer() {
				return nil, errors.New("the snapshot's zones hold two TOP1M sets")
			}
		}
		var err error
		if b.Top1mFallback, err = block(e.top1mFallback); err != nil {
			return nil, err
		}
		b.Apex, err = block(e.apex)
		return b, err
	}
	blocks := func(db map[string]*blockEntry) ([]string, []fileBlock, error) {
		keys, out := make([]string, 0, len(db)), make([]fileBlock, 0, len(db))
		for key, e := range db {
			b, err := block(e)
			if err != nil {
				return nil, nil, err
			}
			keys, out = append(keys, key), append(out, *b)
		}
		return keys, out, nil
	}
	var err error
	if f.DataKeys, f.Data, err = blocks(s.dataDB); err != nil {
		return nil, err
	}
	if f.ZoneKeys, f.Zone, err = blocks(s.zoneDB); err != nil {
		return nil, err
	}
	for key := range top1m {
		f.Top1m = append(f.Top1m, key)
	}
	for key, e := range s.whiteDB {
		f.WhiteKeys = append(f.WhiteKeys, key)
		f.White = append(f.White, fileWhite{e.legacy, e.wildcard, e.important, e.hasBand, e.hasIndex, e.band, e.index})
	}
	f.FeedGroups = make([][2]string, len(s.feedGroupIndexDB))
	for index, fg := range s.feedGroupIndexDB {
		if index < 0 || index >= len(f.FeedGroups) {
			return nil, fmt.Errorf("feed/group index %d is not dense", index)
		}
		f.FeedGroups[index] = [2]string{fg.feed, fg.group}
	}
	regex := func(db *regexDB) (out []fileRegex) {
		for name, e := range db.items() {
			out = append(out, fileRegex{name, e.re.String(), e.important, e.band, e.groupOwner, e.groupOrigin})
		}
		return out
	}
	f.Regex, f.AllowRegex, f.UserRegex, f.UserAllowRegex = regex(s.regexDB), regex(s.allowRegexDB), regex(s.userRegexDB), regex(s.userAllowRegexDB)
	for key, buckets := range s.rejects {
		f.Rejects = append(f.Rejects, fileReject{key[0], key[1], buckets})
	}
	r := s.pslRules
	f.PSL = [6][]string{r.icannExact, r.icannWildcard, r.icannException, r.privateExact, r.privateWildcard, r.privateException}
	for host, e := range s.safeSearchDB {
		f.SafeSearchHosts = append(f.SafeSearchHosts, host)
		f.SafeSearch = append(f.SafeSearch, [4]string{e.a, e.aaaa, e.v4, e.v6})
	}
	return f, nil
}

// snapshot is the snapshot f stores, each regex compiled from its text, marked as a reload's: it carries the runtime tables of
// the live one when swapped in, and its own SafeSearch.
func (f *snapshotFile) snapshot() (*snapshot, error) {
	if len(f.DataKeys) != len(f.Data) || len(f.ZoneKeys) != len(f.Zone) || len(f.WhiteKeys) != len(f.White) ||
		len(f.SafeSearchHosts) != len(f.SafeSearch) {
		return nil, errors.New("a table's keys and values differ in number")
	}
	s := newSnapshot()
	s.importantRules, s.builtinLogFlag = f.ImportantRules, f.BuiltinLogFlag
	s.carryRuntime, s.freshSafeSearch = true, true
	top1m := make(map[string]struct{}, len(f.Top1m))
	for _, name := range f.Top1m {
		top1m[name] = struct{}{}
	}
	var block func(b *fileBlock) *blockEntry
	block = func(b *fileBlock) *blockEntry {
		if b == nil {
			return nil
		}
		e := &blockEntry{log: b.Log, index: b.Index, band: b.Band, important: b.Important, groupOwner: b.GroupOwner,
			groupOrigin: b.GroupOrigin, hasGroupOwner: b.HasGroupOwner, hasGroupOrigin: b.HasGroupOrigin, hasTop1m: b.HasTop1m,
			subdomainsOnly: b.SubdomainsOnly, top1mFallback: block(b.Top1mFallback), apex: block(b.Apex)}
		if b.Top1m {
			e.top1m = top1m
		}
		return e
	}
	blocks := func(keys []string, values []fileBlock) map[string]*blockEntry {
		db := make(map[string]*blockEntry, len(keys))
		for i, key := range keys {
			db[key] = block(&values[i])
		}
		return db
	}
	s.dataDB, s.zoneDB = blocks(f.DataKeys, f.Data), blocks(f.ZoneKeys, f.Zone)
	s.whiteDB = make(map[string]whiteEntry, len(f.WhiteKeys))
	for i, key := range f.WhiteKeys {
		e := f.White[i]
		s.whiteDB[key] = whiteEntry{legacy: e.Legacy, wildcard: e.Wildcard, important: e.Important, band: e.Band, hasBand: e.HasBand,
			index: e.Index, hasIndex: e.HasIndex}
	}
	for index, fg := range f.FeedGroups {
		s.feedGroupIndexDB[index] = feedGroup{fg[0], fg[1]}
	}
	for _, pair := range []struct {
		dst  *regexDB
		rows []fileRegex
	}{{s.regexDB, f.Regex}, {s.allowRegexDB, f.AllowRegex}, {s.userRegexDB, f.UserRegex}, {s.userAllowRegexDB, f.UserAllowRegex}} {
		for _, row := range pair.rows {
			re, err := regexp.Compile(row.Pattern)
			if err != nil {
				return nil, fmt.Errorf("regex %s: %w", row.Name, err)
			}
			pair.dst.set(row.Name, &regexEntry{re: re, important: row.Important, band: row.Band, groupOwner: row.GroupOwner,
				groupOrigin: row.GroupOrigin})
		}
	}
	for _, r := range f.Rejects {
		s.rejects[[2]string{r.Feed, r.Group}] = r.Buckets
	}
	s.pslRules = pslRules{icannExact: f.PSL[0], icannWildcard: f.PSL[1], icannException: f.PSL[2], privateExact: f.PSL[3],
		privateWildcard: f.PSL[4], privateException: f.PSL[5], cachedIndex: new(atomic.Pointer[[2]pslSets])}
	s.safeSearchDB = nil
	if f.HasSafeSearch {
		s.safeSearchDB = make(map[string]safeSearchEntry, len(f.SafeSearchHosts))
		for i, host := range f.SafeSearchHosts {
			e := f.SafeSearch[i]
			s.safeSearchDB[host] = safeSearchEntry{a: e[0], aaaa: e[1], v4: e[2], v6: e[3]}
		}
	}
	return s, nil
}
