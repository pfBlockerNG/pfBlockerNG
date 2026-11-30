// The file input the module built its DNSBL data from until #4303 (slice B-c): the manifest and the raw feed files next to
// it. Core's decider loads the Update worker's snapshot instead; the build oracle and the tests that set a module up from a
// fixture folder still build from the files, through this.
package decider

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// ---------------------------------------------------------------------------------------------------------------
// the manifest (6309-6664)

// dnsblPathWithinBase reports whether the resolved real path of path is inside baseDir. The manifest is published
// next to its raw feeds, so every `raw` file a row references must resolve under the manifest's own directory; links
// are resolved so one inside baseDir cannot point outside it.
func dnsblPathWithinBase(path, baseDir string) bool {
	realBase := pyRealpath(baseDir)
	realPath := pyRealpath(path)
	return pyCommonpath2(realBase, realPath) == realBase
}

func isStringList(value any) bool {
	list, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

// dnsblValidateManifestRaws checks the manifest/v1 contract of a decoded JSON document, then that every raw member is
// a regular file under baseDir. Every shape is checked before any file is touched.
func dnsblValidateManifestRaws(manifest any, baseDir string) error {
	root, ok := manifest.(map[string]any)
	if !ok {
		return generationErrorf("DNSBL manifest/v1 root must be an object")
	}
	// type(version) is int and version == 1: a float spells itself with a fraction or exponent, so only "1" passes.
	if version, ok := root["version"].(json.Number); !ok || version.String() != "1" {
		return generationErrorf("DNSBL manifest/v1 version must be integer 1")
	}

	config, ok := root["config"].(map[string]any)
	if !ok {
		return generationErrorf("DNSBL manifest/v1 config must be an object")
	}
	// issue #1841: top1m_list is RETIRED (#1542 moved TOP1M to the sidecar) but a box upgraded across that retirement
	// still has a manifest carrying it until the next full update rewrites one: tolerated, and read as the TOP1M source
	// of its own vintage (dnsblBuildFromManifest) -- shape still checked.
	for _, field := range []string{"tld_wildcard_blacklist", "tld_wildcard_exclusion", "user_whitelist", "user_unlock", "top1m_list"} {
		if value, present := config[field]; present && !isStringList(value) {
			return generationErrorf("DNSBL manifest/v1 config.%s must be list[str]", field)
		}
	}
	for _, field := range []string{"top1m_enabled", "regex_cap"} {
		if value, present := config[field]; present {
			if _, ok := value.(bool); !ok {
				return generationErrorf("DNSBL manifest/v1 config.%s must be bool", field)
			}
		}
	}
	// issue #3291: the effective global DNSBL mechanism's logging flag for built-in blocks; issue #3539: absent -> "0".
	if value, present := config["builtin_log_flag"]; present {
		flag, ok := value.(string)
		if !ok || !slices.Contains([]string{"0", "1", "2", "3", "4", "5", "6"}, flag) {
			return generationErrorf(`DNSBL manifest/v1 config.builtin_log_flag must be one of "0".."6"`)
		}
	}

	feeds, ok := root["feeds"].([]any)
	if !ok {
		return generationErrorf("DNSBL manifest/v1 feeds must be a list")
	}
	for index, item := range feeds {
		prefix := fmt.Sprintf("DNSBL manifest/v1 feeds[%d]", index)
		feed, ok := item.(map[string]any)
		if !ok {
			return generationErrorf("%s must be an object", prefix)
		}
		for _, field := range []string{"raw", "feed", "group", "log_flag"} {
			if _, ok := feed[field].(string); !ok {
				return generationErrorf("%s.%s must be a string", prefix, field)
			}
		}
		for _, field := range []string{"raw", "feed"} {
			if feed[field].(string) == "" {
				return generationErrorf("%s.%s must be a non-empty string", prefix, field)
			}
		}
		if value, present := feed["provenance"]; present {
			if provenance, ok := value.(string); !ok || provenance != "feed" && provenance != "user" {
				return generationErrorf("%s.provenance must be feed or user", prefix)
			}
		}
		if value, present := feed["mode"]; present {
			if mode, ok := value.(string); !ok || mode != "deny" && mode != "permit" {
				return generationErrorf("%s.mode must be deny or permit", prefix)
			}
		}
		// issue #3648: the Group's "TOP1M Whitelist" box; absent means the box is cleared.
		if value, present := feed["top1m"]; present {
			if _, ok := value.(bool); !ok {
				return generationErrorf("%s.top1m must be bool", prefix)
			}
		}
	}

	for index, item := range feeds {
		raw := item.(map[string]any)["raw"].(string)
		path := raw
		if !strings.HasPrefix(raw, "/") {
			path = pyJoin(baseDir, raw)
		}
		if !dnsblPathWithinBase(path, baseDir) {
			return generationErrorf("DNSBL manifest/v1 feeds[%d].raw resolves outside manifest base: '%s'", index, path)
		}
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return generationErrorf("DNSBL manifest/v1 feeds[%d].raw is missing or not a regular file: '%s'", index, path)
		}
	}
	return nil
}

// feedFile is what dnsblFileLineReader needs of an open feed.
type feedFile interface {
	io.ReadCloser
	Stat() (os.FileInfo, error)
}

// openFeedFile opens one feed. It is a variable so a test can make the open or a read fail after the manifest
// validated, which cannot be staged on disk (root reads anything, and validation refuses a missing file).
var openFeedFile = func(path string) (feedFile, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return file, nil
}

// dnsblFileLineReader is a file-backed lineReader for build(): it maps a feed row's raw reference to its raw lines,
// streamed lazily so peak RAM stays at the dict floor. raw may be an absolute path or a name relative to baseDir (the
// directory holding the manifest). LF is the only record delimiter and actual CR characters are removed from yielded
// lines. failClosed turns any path/open/read failure into a generation error for dnsblBuildFromManifest; direct
// diagnostic readers retain the historical log-and-yield-nothing behavior.
func dnsblFileLineReader(baseDir string, failClosed bool) lineReader {
	return func(raw string) iter.Seq2[string, error] {
		return func(yield func(string, error) bool) {
			fail := func(message string) {
				pyStderr("[pfBlockerNG]: " + message)
				if failClosed {
					yield("", &dnsblGenerationError{message})
				}
			}
			path := raw
			if !strings.HasPrefix(raw, "/") {
				path = pyJoin(baseDir, raw)
			}
			if !dnsblPathWithinBase(path, baseDir) {
				fail(fmt.Sprintf("Refusing DNSBL feed outside base dir: '%s'", path))
				return
			}
			fh, err := openFeedFile(path)
			if err == nil {
				if info, statErr := fh.Stat(); statErr == nil && info.IsDir() {
					fh.Close()
					err = syscall.EISDIR
				}
			}
			if err != nil {
				var pathErr *os.PathError
				if errors.As(err, &pathErr) {
					err = pathErr.Err
				}
				fail(fmt.Sprintf("Failed to read DNSBL feed '%s': %s", path, pyOSError(err, path)))
				return
			}
			defer fh.Close()
			reader := bufio.NewReader(fh)
			for {
				chunk, readErr := reader.ReadBytes('\n')
				if len(chunk) > 0 {
					line := strings.ReplaceAll(decodeReplace(chunk), "\r", "")
					if !yield(strings.TrimSuffix(line, "\n"), nil) {
						return
					}
				}
				if readErr == io.EOF {
					return
				}
				if readErr != nil {
					var pathErr *os.PathError
					if errors.As(readErr, &pathErr) {
						readErr = pathErr.Err
					}
					fail(fmt.Sprintf("Failed while reading DNSBL feed '%s': %s", path, pyOSError(readErr, "")))
					return
				}
			}
		}
	}
}

// sidecarBeforeOpen is a test seam in the window between the path inspection and the open of the TOP1M sidecar; nil
// in production.
var sidecarBeforeOpen func()

// dnsblFixedTop1mLines streams the fixed TOP1M sidecar; any source failure aborts the build.
func dnsblFixedTop1mLines(baseDir string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		path := pyJoin(baseDir, "pfb_py_top1m.txt")
		fail := func(format string, args ...any) { yield("", generationErrorf(format, args...)) }
		if sidecarOpenFlags == 0 {
			fail("TOP1M sidecar cannot be opened without symlink protection: '%s'", path)
			return
		}
		pathStat, err := os.Lstat(path)
		if err != nil {
			fail("TOP1M sidecar unavailable: '%s'", path)
			return
		}
		if !pathStat.Mode().IsRegular() {
			fail("TOP1M sidecar is not a regular file: '%s'", path)
			return
		}
		if sidecarBeforeOpen != nil {
			sidecarBeforeOpen()
		}
		handle, err := os.OpenFile(path, os.O_RDONLY|sidecarOpenFlags, 0)
		if err != nil {
			fail("TOP1M sidecar unavailable: '%s'", path)
			return
		}
		defer handle.Close()
		readFailed := func() { fail("TOP1M sidecar read failed: '%s'", path) }

		opened, err := handle.Stat()
		if err != nil {
			readFailed()
			return
		}
		if !opened.Mode().IsRegular() {
			fail("TOP1M sidecar is not a regular file: '%s'", path)
			return
		}
		if !sameFileState(pathStat, opened) {
			fail("TOP1M sidecar changed before reading: '%s'", path)
			return
		}
		expectedDigest := md5.New()
		if _, err := io.Copy(expectedDigest, handle); err != nil {
			readFailed()
			return
		}
		if _, err := handle.Seek(0, io.SeekStart); err != nil {
			readFailed()
			return
		}
		consumedDigest := md5.New()
		reader := bufio.NewReader(handle)
		for {
			rawLine, readErr := reader.ReadBytes('\n')
			if len(rawLine) > 0 {
				consumedDigest.Write(rawLine)
				if !utf8.Valid(rawLine) { // strict decode
					readFailed()
					return
				}
				if !yield(pyStrip(string(rawLine)), nil) {
					return
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				readFailed()
				return
			}
		}
		consumed, err := handle.Seek(0, io.SeekCurrent)
		if err != nil {
			readFailed()
			return
		}
		finished, err := handle.Stat()
		if err != nil {
			readFailed()
			return
		}
		finalDigest := md5.New()
		if _, err := handle.Seek(0, io.SeekStart); err != nil {
			readFailed()
			return
		}
		if _, err := io.Copy(finalDigest, handle); err != nil {
			readFailed()
			return
		}
		pathname, err := os.Lstat(path)
		if err != nil {
			readFailed()
			return
		}
		openedCtime, openedNlink := statCtimeNlink(opened)
		finishedCtime, finishedNlink := statCtimeNlink(finished)
		pathnameRegular := pathname.Mode().IsRegular()
		pathnameSame := pathnameRegular && os.SameFile(pathname, opened)
		pathnameReplaced := pathnameRegular && !pathnameSame && finishedNlink < openedNlink
		fdMetadataChanged := finishedCtime != openedCtime || finishedNlink != openedNlink
		if consumed != finished.Size() ||
			!sameFileState(opened, finished) ||
			!bytes.Equal(consumedDigest.Sum(nil), expectedDigest.Sum(nil)) ||
			!bytes.Equal(finalDigest.Sum(nil), expectedDigest.Sum(nil)) ||
			!(pathnameSame || pathnameReplaced) ||
			(fdMetadataChanged && !pathnameReplaced) {
			fail("TOP1M sidecar changed while reading: '%s'", path)
		}
	}
}

// sameFileState is Python's (st_dev, st_ino, st_mode, st_size, st_mtime_ns) equality.
func sameFileState(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().UnixNano() == b.ModTime().UnixNano()
}

// stringList is `list(value)` of a validated list[str]; a missing key is an empty list.
func stringList(value any) []string {
	list, _ := value.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, item.(string))
	}
	return out
}

// dnsblConfigFromManifest shapes the manifest's config block into the build() config.
//
// The public-suffix oracle is not part of the manifest: a shipped dnsbl_psl file (pfb["pfb_py_psl"]) gated by
// python_tld_wildcard or TLD-Allow. A manifest config.tld_master key (a stale pre-#1255 shape)
// is ignored entirely. issue #2371 adds a THIRD gate: either psl_feed_private_policy or psl_feed_icann_policy != "honor"
// also requires the authority. With any gate ON, a missing/corrupt authority is an error (fail-closed, no silent empty
// rule set); with all OFF it is never opened. The manifest is already validated; baseDir is unused, as in Python.
func (m *pfbUnbound) dnsblConfigFromManifest(manifest map[string]any, _ string) (buildConfig, error) {
	config, _ := manifest["config"].(map[string]any)
	set := &m.pfb

	privatePolicy := set.pslFeedPrivatePolicy
	icannPolicy := set.pslFeedIcannPolicy
	rules, err := loadPslAuthority(set.pfbPyPsl, set.pythonTldWildcard || set.tldAllow || privatePolicy != "honor" || icannPolicy != "honor")
	if err != nil {
		return buildConfig{}, err
	}

	// ADR-07: the static-cap flag reaches build() via the ini-derived pfb setting (the cap setting lives in
	// pfb_unbound.ini MAIN, not the manifest); a manifest config.regex_cap (if present) takes precedence.
	regexCap := set.regexCap
	if value, ok := config["regex_cap"].(bool); ok {
		regexCap = value
	}
	builtinLogFlag := "0"
	if value, ok := config["builtin_log_flag"].(string); ok {
		builtinLogFlag = value
	}

	return buildConfig{
		pslRules:             rules,
		pslWildcardEnabled:   set.pythonTldWildcard,
		pslIncludePrivate:    set.pslIncludePrivate,
		pslFeedPrivatePolicy: privatePolicy,
		pslFeedIcannPolicy:   icannPolicy,
		tldWildcardBlacklist: stringList(config["tld_wildcard_blacklist"]),
		tldWildcardExclusion: stringList(config["tld_wildcard_exclusion"]),
		userWhitelist:        stringList(config["user_whitelist"]),
		// ADR-06 (#51): the temporary per-alert unlock set -> band-6 whiteDB allows.
		userUnlock:     stringList(config["user_unlock"]),
		regexCap:       regexCap,
		builtinLogFlag: builtinLogFlag,
	}, nil
}

// manifestFromDocument reads a validated manifest document's feeds.
func manifestFromDocument(document map[string]any) buildManifest {
	var manifest buildManifest
	feeds, _ := document["feeds"].([]any)
	for _, item := range feeds {
		row := item.(map[string]any)
		str := func(field string) string { value, _ := row[field].(string); return value }
		top1m, _ := row["top1m"].(bool)
		manifest.feeds = append(manifest.feeds, manifestFeed{
			raw: str("raw"), feed: str("feed"), group: str("group"), logFlag: str("log_flag"),
			mode: str("mode"), provenance: str("provenance"), top1m: top1m,
		})
	}
	return manifest
}

// parseManifestJSON is json.load of a UTF-8 text file: the whole text is one JSON value, numbers keep their int /
// float spelling (decoded as json.Number), and a file that is not UTF-8 is an error rather than silently repaired.
// shortcut: Python also accepts the NaN / Infinity / -Infinity literals and lone-surrogate escapes, and raises
// RecursionError (not caught) past about 1000 nested levels; here they are decode errors. PHP's json_encode writes none
// of them, so an unknown key carrying one never reaches a manifest; the error text is Go's, not json's.
func parseManifestJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, &valueError{"'utf-8' codec can't decode the manifest: invalid data"}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, &valueError{"Extra data"}
	}
	return document, nil
}

// dnsblBuildFromManifest reads the per-feed manifest JSON and BUILDS the DNSBL structure-set from raw. This is the
// ADR-06 init swap point: a pure (manifest+raw) -> buildResult step that a zero-downtime reload runs off to the side
// and swaps in. The manifest carries `feeds` (one row per raw feed file) and a `config` block; top1m_enabled is taken
// from config["top1m_enabled"]. It returns nil when the manifest is absent or cannot be built -- ADR-65: the caller
// then leaves dataDB/zoneDB/whiteDB EMPTY (no fallback); the open ledger entry is the signal.
func (m *pfbUnbound) dnsblBuildFromManifest(manifestPath string) *buildResult {
	result, _ := m.dnsblBuildFromManifestWhy(manifestPath)
	return result
}

// dnsblBuildFromManifestWhy is dnsblBuildFromManifest with the reason it returned nil: the message of the ledger entry it
// opened, which init gives the snapshot (snapshot.dnsblUnbuilt).
func (m *pfbUnbound) dnsblBuildFromManifestWhy(manifestPath string) (*buildResult, string) {
	if info, err := os.Stat(manifestPath); err != nil || !info.Mode().IsRegular() {
		// ADR-65: fail LOUD, never stale-serve -- open (never close-only) so the missing manifest surfaces via the
		// ledger instead of silently doing nothing.
		why := "DNSBL manifest absent: " + manifestPath + " -- DNSBL not loaded"
		m.pfbPyStatusOpen("dnsbl", manifestPath, "parse", why)
		return nil, why
	}

	data, err := os.ReadFile(manifestPath)
	var document any
	if err == nil {
		document, err = parseManifestJSON(data)
	}
	if err != nil {
		message := err.Error()
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			message = pyOSError(pathErr.Err, manifestPath)
		}
		why := fmt.Sprintf("Failed to load DNSBL manifest '%s': %s", manifestPath, message)
		pyStderr("[pfBlockerNG]: " + why)
		m.pfbPyStatusOpen("dnsbl", manifestPath, "parse", why)
		return nil, why
	}

	result, err := m.buildFromManifestDocument(manifestPath, document)
	if err != nil {
		why := "Failed to build DNSBL structures from raw: " + err.Error()
		pyStderr("[pfBlockerNG]: " + why)
		m.pfbPyStatusOpen("dnsbl", manifestPath, "parse", why)
		return nil, why
	}

	m.pfbPyStatusClose("dnsbl", manifestPath, "parse")
	return result, ""
}

// buildFromManifestDocument is the try-block of dnsbl_build_from_manifest: any error is one Python raises there.
func (m *pfbUnbound) buildFromManifestDocument(manifestPath string, document any) (*buildResult, error) {
	root, ok := document.(map[string]any)
	if !ok {
		return nil, generationErrorf("DNSBL manifest/v1 root must be an object")
	}
	absolute, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(absolute)
	if err := dnsblValidateManifestRaws(root, baseDir); err != nil {
		return nil, err
	}
	manifestConfig := root["config"].(map[string]any)
	config, err := m.dnsblConfigFromManifest(root, baseDir)
	if err != nil {
		return nil, err
	}
	top1mEnabled, _ := manifestConfig["top1m_enabled"].(bool)
	// issue #1841: a manifest still carrying the retired inline TOP1M list predates the sidecar (#1542), which
	// therefore does not exist on that box yet -- read the list the manifest itself ships so an upgrade keeps the DNSBL
	// it had, and warn so the retirement stays visible until the next full update rewrites the manifest.
	legacyTop1m, hasLegacyTop1m := manifestConfig["top1m_list"]
	if hasLegacyTop1m {
		action := "ignoring it (TOP1M is disabled)"
		if top1mEnabled {
			action = "reading TOP1M from it"
		}
		pyStderr(fmt.Sprintf("[pfBlockerNG]: DNSBL manifest '%s' still carries the retired config.top1m_list -- %s until the next full update rewrites the manifest",
			manifestPath, action))
	}
	var top1mLines iter.Seq2[string, error]
	switch {
	case !top1mEnabled:
		top1mLines = lineSeq(nil)
	case hasLegacyTop1m:
		top1mLines = lineSeq(stringList(legacyTop1m))
	default:
		top1mLines = dnsblFixedTop1mLines(baseDir)
	}
	return build(manifestFromDocument(root), config, dnsblFileLineReader(baseDir, true), top1mEnabled, top1mLines)
}

// read is ConfigParser.read([path], encoding="utf-8"): a file that cannot be opened is skipped without an error, a
// file that is not UTF-8 is a read error, and the text gets universal newlines.
// shortcut: Python decodes in 8 KiB chunks and parses the lines of the chunks before the bad byte; this decodes the
// whole file first, so a non-UTF-8 file leaves the config empty. They agree for files under 8 KiB; upgrade if the
// ini grows past it.
func (c *configParser) read(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if !utf8.Valid(data) {
		bad := 0
		for bad < len(data) {
			r, size := utf8.DecodeRune(data[bad:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			bad += size
		}
		return &valueError{fmt.Sprintf("'utf-8' codec can't decode byte 0x%02x in position %d: invalid data", data[bad], bad)}
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	return c.readString(strings.ReplaceAll(text, "\r", "\n"), path)
}

// pyTextLines is the lines a Python text-mode file iteration yields: universal newlines, undecodable bytes replaced
// (errors="replace").
// shortcut: Go replaces every invalid byte with U+FFFD where Python replaces a truncated sequence with one; the files
// are PHP-written domain lists, so a name with undecodable bytes matches no query either way.
func pyTextLines(data []byte) []string {
	text := string([]rune(string(data)))
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// pyListRepr is repr() of a list of str.
func pyListRepr(row []string) string {
	reprs := make([]string, len(row))
	for i, field := range row {
		reprs[i] = pysem.Repr(field)
	}
	return "[" + strings.Join(reprs, ", ") + "]"
}

// loadSafesearchDb parses the SafeSearch Redirection CSV into safeSearchDB: 3 columns (domain, A, AAAA: an A/AAAA
// rewrite or nxdomain) or 5 (domain, cname, target, baked v4, baked v6: a CNAME redirect, issue #149).
// shortcut: encoding/csv skips a blank line where Python's csv.reader yields an empty row that is reported as
// "Failed to parse ...: []", and it reads `"a"b,c,d` as the one field `a"b,c,d` where Python reads the three columns
// ab, c and d. Probed on both; every other row shape the loader meets (quoted separators, doubled quotes, empty and
// padded fields) reads alike. PHP writes the file as one unquoted row per domain, so neither difference can occur;
// upgrade to a port of the excel dialect if the file ever has another writer.
func (m *pfbUnbound) loadSafesearchDb(safeSearchDB map[string]safeSearchEntry) {
	if m.readSafesearch(safeSearchDB) {
		m.pfb.safeSearchDB = true
	}
}

// readSafesearch is loadSafesearchDb without setting the module's switch: whether the file was read.
func (m *pfbUnbound) readSafesearch(safeSearchDB map[string]safeSearchEntry) bool {
	pfb := &m.pfb
	if !isFile(pfb.pfbPySs) {
		m.pfbPyStatusClose("dnsbl", pfb.pfbPySs, "parse")
		return false
	}
	data, err := m.readFile(pfb.pfbPySs)
	if err == nil {
		reader := csv.NewReader(strings.NewReader(strings.Join(pyTextLines(data), "\n")))
		reader.FieldsPerRecord = -1
		reader.LazyQuotes = true
		for {
			var row []string
			if row, err = reader.Read(); err != nil {
				break
			}
			switch len(row) {
			case 3:
				safeSearchDB[row[0]] = safeSearchEntry{a: row[1], aaaa: row[2]}
			case 5:
				safeSearchDB[row[0]] = safeSearchEntry{a: row[1], aaaa: row[2], v4: row[3], v6: row[4]}
			default:
				pyStderr(fmt.Sprintf("[pfBlockerNG]: Failed to parse: %s: %s", pfb.pfbPySs, pyListRepr(row)))
			}
		}
		if err == io.EOF {
			err = nil
		}
	}
	if err != nil {
		// #714 FIX #6: name the SafeSearch source, not the zone list.
		failure := fmt.Sprintf("Failed to load: %s: %v", pfb.pfbPySs, err)
		pyStderr("[pfBlockerNG]: " + failure)
		m.pfbPyStatusOpen("dnsbl", pfb.pfbPySs, "parse", failure)
		return false
	}
	m.pfbPyStatusClose("dnsbl", pfb.pfbPySs, "parse")
	return true
}

func pyJoin(path, name string) string {
	switch {
	case strings.HasPrefix(name, "/"):
		return name
	case path == "" || strings.HasSuffix(path, "/"):
		return path + name
	}
	return path + "/" + name
}

// pySplit is posixpath.split.
func pySplit(path string) (head, tail string) {
	i := strings.LastIndex(path, "/") + 1
	head, tail = path[:i], path[i:]
	if head != "" && strings.Trim(head, "/") != "" {
		head = strings.TrimRight(head, "/")
	}
	return head, tail
}

// pyRealpath is os.path.realpath(path) (non-strict): symlinks resolve as far as the path exists.
// shortcut: a readlink that fails after lstat saw a symlink (a race) keeps the component as it is, where Python raises
// OSError; normpath is filepath.Clean, which differs only for a leading "//" (POSIX keeps two slashes).
func pyRealpath(path string) string {
	joined, _ := joinRealpath("", path, map[string]*string{})
	if !strings.HasPrefix(joined, "/") {
		cwd, err := os.Getwd()
		if err == nil {
			joined = pyJoin(cwd, joined)
		}
	}
	return filepath.Clean(joined)
}

// joinRealpath is posixpath._joinrealpath; a nil seen value is Python's None (a symlink being resolved).
func joinRealpath(path, rest string, seen map[string]*string) (string, bool) {
	if strings.HasPrefix(rest, "/") {
		rest = rest[1:]
		path = "/"
	}
	for rest != "" {
		name, remaining, _ := strings.Cut(rest, "/")
		rest = remaining
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			if path != "" {
				head, tail := pySplit(path)
				path = head
				if tail == ".." {
					path = pyJoin(pyJoin(path, ".."), "..")
				}
			} else {
				path = ".."
			}
			continue
		}
		newpath := pyJoin(path, name)
		info, err := os.Lstat(newpath)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			path = newpath
			continue
		}
		if resolved, ok := seen[newpath]; ok {
			if resolved != nil {
				path = *resolved
				continue
			}
			return pyJoin(newpath, rest), false
		}
		seen[newpath] = nil
		target, err := os.Readlink(newpath)
		if err != nil {
			path = newpath
			continue
		}
		var ok bool
		path, ok = joinRealpath(path, target, seen)
		if !ok {
			return pyJoin(path, rest), false
		}
		resolved := path
		seen[newpath] = &resolved
	}
	return path, true
}

// pyCommonpath2 is os.path.commonpath([a, b]) for two absolute paths.
func pyCommonpath2(a, b string) string {
	split := func(path string) []string {
		var parts []string
		for _, part := range strings.Split(path, "/") {
			if part != "" && part != "." {
				parts = append(parts, part)
			}
		}
		return parts
	}
	pa, pb := split(a), split(b)
	common := 0
	for common < len(pa) && common < len(pb) && pa[common] == pb[common] {
		common++
	}
	return "/" + strings.Join(pa[:common], "/")
}

// loadPslAuthority loads one shipped PSL authority, or returns empty rules while disabled.
// shortcut: Python's OSError text ("[Errno 2] No such file or directory: 'p'") and UnicodeDecodeError text differ
// from Go's, and os.access(R_OK) is not called (open refuses an unreadable file the same way). The refusal is the
// same ValueError carrying the path; only the logged message differs.
func loadPslAuthority(path string, enabled bool) (pslRules, error) {
	if !enabled {
		return pslRules{}, nil
	}
	rules, err := func() (pslRules, error) {
		info, err := os.Stat(path)
		if err != nil {
			return pslRules{}, err
		}
		if !info.Mode().IsRegular() {
			return pslRules{}, &valueError{"authority is not a readable regular file"}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return pslRules{}, err
		}
		return parsePslAuthority(data)
	}()
	if err != nil {
		return pslRules{}, &valueError{"PSL authority '" + path + "': " + err.Error()}
	}
	return rules, nil
}
