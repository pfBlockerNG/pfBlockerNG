// Package unboundacl walks the client part of Unbound's access-control list the way Unbound reads it: the rows of its config file
// and of every file the config includes, which is where pfSense's access_lists.conf, pfBlockerNG's marked clause and an admin's
// custom options all end up. The pfSense driver (the Outpost) sends the rows to Core as the platform document's acls section
// (#4448): Core never reads Unbound's config.
package unboundacl

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

const (
	maxACLLine  = 4096 // longer lines are skipped: real `access-control:` and `include:` rows are far shorter
	maxACLDepth = 100  // nested includes; a self-including config stops here (Unbound stops at its open-file limit)
	maxACLFiles = 4096 // files read for one config, so that a glob cycle cannot fan out without end
	aclWaitLog  = 10   // refreshes before logging a changing ACL file or disregarding a new file without ACL directives

	// maxACLBytes is what one walk reads, the config and its includes together. The host, lease and OpenVPN client files
	// pfSense includes hold a few short rows a client, so even maxACLFiles of them stay far below it.
	maxACLBytes = 256 << 20
)

// unreadable is the failed section's reason: it names no path (the walker logs the details).
const unreadable = "the Resolver's access control cannot be read"

// Walker walks one config, again only when a file or glob it read changed. It is not safe for concurrent use.
type Walker struct {
	path    string
	logf    func(format string, args ...any)
	deps    aclDeps
	walked  bool
	good    bool // a walk has loaded
	section platform.ACLs

	held    map[string]bool // files with ACL directives in the active walk
	known   map[string]bool // files read before the current wait
	failed  bool
	pending *pendingACL
}

type pendingACL struct {
	rows         []platform.ACLRow
	contributors map[string]bool // files with ACL directives in any walk since staging began
	opened       int
	waited       int
}

// New walks the config at path at once.
func New(path string, logf func(format string, args ...any)) *Walker {
	w := &Walker{path: path, logf: logf}
	w.Refresh()
	return w
}

// Refresh rereads changed inputs or publishes staged rows after a stable check. Startup loads immediately.
// A later walk keeps the last good section until the files that supply ACL directives stop changing for one check.
func (w *Walker) Refresh() bool {
	if w.walked && !w.deps.changed() {
		if w.pending == nil {
			return false
		}
		w.publish(w.deps)
		return true
	}
	start := !w.walked
	w.walked = true
	c := newConfWalker()
	err := c.file(w.path, 0)
	previous := w.deps
	w.deps = c.deps
	if err != nil {
		w.pending, w.failed = nil, true
		w.known = c.deps.read(w.known)
		if w.good {
			// The section stays the last good one: a Core that restarts has only what the Outpost sends.
			w.logf("acl: %v; Core keeps the last good rows", err)
			return true
		}
		w.logf("acl: %v; no good walk yet", err)
		w.section = platform.ACLs{Section: platform.Section{State: platform.Failed, Reason: unreadable}}
		return true
	}
	if !start && !w.failed {
		counts := func(path string) bool {
			return path == w.path || w.held[path] || w.pending != nil && w.pending.contributors[path]
		}
		changing := cmp.Or(c.deps.unlike(previous, counts), previous.unlike(c.deps, counts))
		if changing == "" && w.pending != nil && w.pending.waited+1 < aclWaitLog {
			changing = c.deps.unlike(previous, func(path string) bool { return !w.known[path] })
		}
		if changing == "" {
			if w.pending != nil {
				w.publish(previous)
			}
			w.known = c.deps.read(nil)
			return true
		}
		if w.pending != nil {
			w.pending.waited++
			if w.pending.waited == aclWaitLog {
				w.logf("acl: new rows still waiting: %s keeps changing", changing)
			}
		}
	}
	w.failed = false
	c.allowImplicit()
	rows := make([]platform.ACLRow, 0, len(c.rows))
	for p, a := range c.rows {
		rows = append(rows, platform.ACLRow{Netblock: p, Action: a})
	}
	slices.SortFunc(rows, func(a, b platform.ACLRow) int { return a.Netblock.Compare(b.Netblock) })
	if w.pending == nil {
		w.pending = &pendingACL{contributors: make(map[string]bool)}
	}
	c.deps.addContributors(w.pending.contributors)
	w.pending.rows, w.pending.opened = rows, c.opened
	if start {
		w.publish(c.deps)
	}
	return true
}

func (w *Walker) publish(deps aclDeps) {
	w.logf("acl: loaded %d entries from %d files starting at %s", len(w.pending.rows), w.pending.opened, w.path)
	w.section = platform.ACLs{Section: platform.Section{State: platform.Loaded}, Rows: w.pending.rows}
	w.pending, w.good = nil, true
	w.held = make(map[string]bool)
	deps.addContributors(w.held)
	w.known = deps.read(nil)
}

// Section is the last walk's acls section: its rows, distinct netblocks in a fixed order, or why there are none.
func (w *Walker) Section() platform.ACLs { return w.section }

// Settling reports that the last walk has rows waiting for a stable check.
func (w *Walker) Settling() bool { return w.pending != nil }

// aclFile is a file the rules came from. info is nil when the path was absent or could not be opened for any
// reason but permission, so that failure is retried on the next Refresh.
type aclFile struct {
	path   string
	info   os.FileInfo
	read   bool
	counts bool // contains an ACL, include or directory directive
}

func (d aclDeps) read(previous map[string]bool) map[string]bool {
	read := make(map[string]bool)
	maps.Copy(read, previous)
	for _, file := range d.files {
		if file.read {
			read[file.path] = true
		}
	}
	return read
}

// unlike names a file changed since other, considering directives from either walk and files named by counts.
func (d aclDeps) unlike(other aclDeps, counts func(path string) bool) string {
	files := make(map[string]aclFile, len(other.files))
	for _, file := range other.files {
		files[file.path] = file
	}
	for _, file := range d.files {
		prior := files[file.path]
		if !file.counts && !prior.counts && !counts(file.path) {
			continue
		}
		if file.info == nil || prior.info == nil || !sameFile(file.info, prior.info) {
			return file.path
		}
	}
	return ""
}

// aclGlob is an `include:` pattern and the files it matched. failed is set when a directory the pattern needs could
// not be listed (matches is then empty): the glob stays a dependency, so the ACL reloads once it can be listed.
type aclGlob struct {
	pattern string
	matches []string
	failed  bool
}

// aclDeps is everything a load read: a change to any of it can change the rules.
type aclDeps struct {
	files []aclFile
	globs []aclGlob
	dirs  map[string]bool // resolved directory directives and whether each named a directory
}

func (d aclDeps) addContributors(paths map[string]bool) {
	for _, file := range d.files {
		if file.counts {
			paths[file.path] = true
		}
	}
}

func (d aclDeps) changed() bool {
	for _, f := range d.files {
		fi, err := os.Stat(f.path)
		if (err != nil) != (f.info == nil) || (err == nil && !sameFile(f.info, fi)) {
			return true
		}
	}
	for dir, exists := range d.dirs {
		if directoryExists(dir) != exists {
			return true
		}
	}
	for _, g := range d.globs {
		if matches, err := globFiles(g.pattern); (err != nil) != g.failed || !slices.Equal(matches, g.matches) {
			return true
		}
	}
	return false
}

// confWalker reads an Unbound config the way Unbound does: line by line, an `include:` read where it stands, so
// that of identical prefixes the row read last wins whichever file it is in.
type confWalker struct {
	rows     map[netip.Prefix]platform.ACLAction
	deps     aclDeps
	opened   int
	bytes    int64          // read so far, from every file
	implicit []netip.Prefix // netblocks named by an implicit-allow row; allowed after the walk
	dir      string         // Unbound's working directory at this line, empty until a directory directive changes it
	cur      int            // index of the file currently being read
}

func newConfWalker() *confWalker {
	return &confWalker{rows: map[netip.Prefix]platform.ACLAction{}, deps: aclDeps{dirs: map[string]bool{}}}
}

// file reads path as a stream (an include can be a DNSBL list of millions of lines). The identity recorded for it
// is taken BEFORE the read: a writer racing the read then changes (mtime, size, mode) against it, so the next
// Refresh reloads instead of trusting a torn read. A permission error keeps the stat taken before Open, so it is
// retried only once that stat changes. A file neither plain nor /dev/null, or a walk over maxACLBytes, is an
// error too; any other is one Unbound would not start on either.
func (w *confWalker) file(path string, depth int) error {
	if depth > maxACLDepth {
		return fmt.Errorf("%s: includes nest more than %d deep", path, maxACLDepth)
	}
	if w.opened++; w.opened > maxACLFiles {
		return fmt.Errorf("%s: more than %d files included", path, maxACLFiles)
	}
	before, statErr := os.Stat(path)
	f, err := openNoWait(path)
	if err != nil {
		failed := aclFile{path: path}
		if statErr == nil && errors.Is(err, fs.ErrPermission) {
			failed.info = before
		}
		w.deps.files = append(w.deps.files, failed)
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	w.deps.files = append(w.deps.files, aclFile{path: path, info: info})

	if err := plain(path, info); err != nil {
		return err
	}
	from := w.cur
	w.cur = len(w.deps.files) - 1
	w.deps.files[w.cur].read = true
	defer func() { w.cur = from }()

	r := bufio.NewReaderSize(cappedReader{f, w, path}, maxACLLine+2) // a longer line comes back as ErrBufferFull and is skipped
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
			if err == nil {
				continue
			}
			line = nil // skip an overlong final line too
		}
		if err == io.EOF {
			return w.line(path, depth, line)
		}
		if err != nil {
			return err
		}
		if err := w.line(path, depth, bytes.TrimRight(line, "\n")); err != nil {
			return err
		}
	}
}

// openNoWait opens path for reading and returns at once, also when it is a pipe that no process writes to.
func openNoWait(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// ReadConf is the config at path, read as a walk reads it: at once, a plain file only, and at most maxACLBytes.
func ReadConf(path string) ([]byte, error) {
	f, err := openNoWait(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := plain(path, info); err != nil {
		return nil, err
	}
	return io.ReadAll(cappedReader{f, newConfWalker(), path})
}

// plain is why the file of info cannot be read as a config, nil when it can.
func plain(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() && !isDevNull(info) {
		return fmt.Errorf("%s: not a regular file", path)
	}
	return nil
}

// isDevNull reports whether info is /dev/null, which Unbound reads as an empty file.
func isDevNull(info os.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}

// cappedReader counts what is read from r towards maxACLBytes of w's walk; the read that passes it fails, so a file is
// never taken as ending there.
type cappedReader struct {
	r    io.Reader
	w    *confWalker
	path string
}

func (c cappedReader) Read(p []byte) (int, error) {
	if left := maxACLBytes + 1 - c.w.bytes; int64(len(p)) > left { // one byte over is enough to tell
		p = p[:left]
	}
	n, err := c.r.Read(p)
	if c.w.bytes += int64(n); c.w.bytes > maxACLBytes {
		return 0, fmt.Errorf("%s: the config and its includes hold more than %d bytes", c.path, maxACLBytes)
	}
	return n, err
}

// line acts on an `access-control:` row and an `include:` (or `include-toplevel:`) directive; keywords start the
// line, as pfSense and Unbound's own tools write them.
func (w *confWalker) line(from string, depth int, raw []byte) error {
	line := bytes.TrimLeft(raw, " \t")
	if bytes.HasPrefix(line, []byte("access-control")) && rowContinues(string(line)) {
		return fmt.Errorf("%s: access-control without its netblock and action on one line", from)
	}
	switch {
	case bytes.HasPrefix(line, []byte("access-control:")):
		w.deps.files[w.cur].counts = true
		if prefix, action, ok := parseACLLine(string(raw)); ok {
			w.rows[prefix] = action
		}
	case bytes.HasPrefix(line, []byte("access-control-")):
		w.deps.files[w.cur].counts = true
		if prefix, ok := parseImplicitRow(string(line)); ok {
			w.implicit = append(w.implicit, prefix)
		}
	case bytes.HasPrefix(line, []byte("include:")), bytes.HasPrefix(line, []byte("include-toplevel:")):
		w.deps.files[w.cur].counts = true
		return w.include(from, depth, string(line))
	case bytes.HasPrefix(line, []byte("directory:")):
		w.deps.files[w.cur].counts = true
		return w.chdir(from, string(line))
	}
	return nil
}

// chdir follows a `directory:` as Unbound does when it reads one: it changes into it at once, a relative one taken from
// where it stands, and stays where it was when the value is `""` or names no directory (Unbound only logs that). A value
// on a later line, which Unbound would read, is an error. The Outpost and Unbound start read as root.
func (w *confWalker) chdir(from, directive string) error {
	rest := strings.TrimLeft(directive[strings.IndexByte(directive, ':')+1:], " \t\r")
	if rest == "" || rest[0] == '#' {
		return fmt.Errorf("%s: directory without a path", from)
	}
	value, err := directiveValue(from, directive, `"'`)
	if err != nil || value == "" {
		return err
	}
	dir := w.resolve(value)
	ok := directoryExists(dir)
	w.deps.dirs[dir] = ok
	if ok {
		w.dir = dir
	}
	return nil
}

// resolve gives a relative path from where Unbound stands, joined, not cleaned: the kernel resolves its `..`.
func (w *confWalker) resolve(path string) string {
	if w.dir == "" || filepath.IsAbs(path) {
		return path
	}
	return strings.TrimSuffix(w.dir, "/") + "/" + path
}

// directiveValue is the value after a directive's colon as Unbound's lexer reads it: a word quoted with one of quotes
// (quotes removed), or an unquoted word, which ends at a space, tab, CR or quote. A backslash and the character after
// it are kept as they are, so an escaped space or quote does not end the value.
func directiveValue(from, directive, quotes string) (string, error) {
	rest := strings.TrimLeft(directive[strings.IndexByte(directive, ':')+1:], " \t")
	end, quoted := " \t\r\"'", rest != "" && strings.IndexByte(quotes, rest[0]) >= 0
	if quoted {
		end, rest = rest[:1], rest[1:]
	}
	if i := unescapedDelimiter(rest, end); i >= 0 {
		return rest[:i], nil
	}
	if quoted {
		return "", fmt.Errorf("%s: unterminated quote in %q", from, directive)
	}
	return rest, nil
}

// globMeta escapes the characters filepath.Match reads as a pattern.
var globMeta = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// directoryExists also recognizes directories that Unbound can enter as root but a non-root walk cannot stat.
func directoryExists(path string) bool {
	info, err := os.Stat(path)
	return errors.Is(err, fs.ErrPermission) || err == nil && info.IsDir()
}

// include follows one directive: a quoted or unquoted path (an unquoted one ends at a space, tab or CR, as in Unbound's
// lexer), or a glob (`*`, `?`, `[`) whose matches Unbound reads in sorted order. shortcut: brace and tilde patterns
// fail the walk; pfSense writes neither.
func (w *confWalker) include(from string, depth int, directive string) error {
	target, err := directiveValue(from, directive, `"`) // Unbound's include takes double quotes only
	if err != nil {
		return err
	}
	switch {
	case target == "":
		return fmt.Errorf("%s: include without a path", from)
	case strings.ContainsAny(target, "{~"):
		return fmt.Errorf("%s: include %q: brace and tilde patterns are not supported", from, target)
	}
	if !strings.ContainsAny(target, "*?[") {
		return w.file(w.resolve(target), depth+1) // Unbound opens a relative include from its `directory:`
	}
	pattern := strings.ReplaceAll(target, "[!", "[^") // glob(3) negates with '!'; filepath.Match negates with '^'
	if w.dir != "" && !filepath.IsAbs(pattern) {
		pattern = strings.TrimSuffix(globMeta.Replace(w.dir), "/") + "/" + pattern // the directory is a name, not a pattern
	}
	matches, err := globFiles(pattern)
	w.deps.globs = append(w.deps.globs, aclGlob{pattern: pattern, matches: matches, failed: err != nil})
	if err != nil {
		return fmt.Errorf("%s: include %q: %w", from, target, err)
	}
	for _, m := range matches {
		if err := w.file(m, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// allowImplicit gives each implicit-allow netblock that no access-control row names the `allow` Unbound gives it.
func (w *confWalker) allowImplicit() {
	for _, p := range w.implicit {
		if _, listed := w.rows[p]; !listed {
			w.rows[p] = platform.Allow
		}
	}
}

// globFiles is filepath.Glob without its leading-dot rule (a wildcard never matches a dot-name the pattern does not
// spell out, as glob(3) does) and without its silence about I/O: a directory it cannot list, whether the pattern spells
// it out or a wildcard names it, fails the walk (issue #3654), where filepath.Glob skips it and the include reads as
// empty. A directory that is not there, is not one, or is a symlink loop matches nothing, as in glob(3): a stray link
// in a directory a `*` names must not fail the include, which would keep rules the config no longer has.
// A component without a pattern character is looked up, not listed, so `.`, `..` and an empty one match and its parent
// need only be searchable. A component with one that starts with a dot, escaped or not, is also matched against `.` and
// `..`, which the listing never names and glob(3) reads from the directory, so `.*` and `\.*` match them.
func globFiles(pattern string) ([]string, error) {
	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}
	dir, file := filepath.Split(pattern)
	switch dir {
	case "":
		dir = "."
	case string(filepath.Separator):
	default:
		dir = dir[:len(dir)-1]
	}
	dirs := []string{dir}
	if strings.ContainsAny(dir, `*?[\`) {
		var err error
		if dirs, err = globFiles(dir); err != nil {
			return nil, err
		}
	}
	name, literal := literalComponent(file)
	dotted := strings.HasPrefix(file, ".") || strings.HasPrefix(file, `\.`) // glob(3) looks for the dot after the escape
	var matches []string
	for _, d := range dirs {
		var fi os.FileInfo
		var err error
		if literal {
			_, err = os.Lstat(joinName(d, name))
		} else {
			fi, err = os.Stat(d)
		}
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
				continue
			}
			return nil, err
		}
		if literal {
			matches = append(matches, joinName(d, name))
			continue
		}
		if !fi.IsDir() {
			continue // a wildcard directory component also names plain files
		}
		names, err := readDirNames(d)
		if err != nil {
			return nil, err
		}
		if dotted {
			names = append([]string{".", ".."}, names...)
		}
		for _, n := range names {
			if strings.HasPrefix(n, ".") && !dotted {
				continue
			}
			if ok, _ := filepath.Match(file, n); ok {
				matches = append(matches, joinName(d, n))
			}
		}
	}
	slices.Sort(matches) // whole paths: `n-1/x` comes before `n/x`
	return matches, nil
}

// literalComponent is component without its backslash escapes; ok is false when it holds an unescaped `*`, `?` or `[`.
func literalComponent(component string) (name string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(component); i++ {
		switch {
		case component[i] == '\\' && i+1 < len(component):
			i++
		case strings.IndexByte("*?[", component[i]) >= 0:
			return "", false
		}
		b.WriteByte(component[i])
	}
	return b.String(), true
}

// readDirNames returns the sorted names in dir, and any error listing it.
func readDirNames(dir string) ([]string, error) {
	f, err := openNoWait(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	slices.Sort(names)
	return names, err
}

// joinName is dir/name without cleaning the path, so a `..` after a symlink goes where the kernel takes it, as glob(3)
// leaves it.
func joinName(dir, name string) string {
	switch {
	case dir == ".":
		return name
	case strings.HasSuffix(dir, "/"):
		return dir + name
	}
	return dir + "/" + name
}
