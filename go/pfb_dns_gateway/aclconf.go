package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	maxACLLine  = 4096 // longer lines are skipped: real `access-control:` and `include:` rows are far shorter
	maxACLDepth = 100  // nested includes; a self-including config stops here (Unbound stops at its open-file limit)
	maxACLFiles = 4096 // files read for one config, so that a glob cycle cannot fan out without end

	// maxACLBytes is what one load reads, the config and its includes together. The large ones are an admin's own block
	// lists: at 60 bytes a row this is over 4 million rows. pfSense's host, lease and OpenVPN client files hold a few
	// short rows a client, so even maxACLFiles of them stay far below it.
	maxACLBytes = 256 << 20
)

// aclFile is a file the rules came from. info is nil when the path was absent or could not be opened for any
// reason but permission, so that failure is retried on the next Refresh.
type aclFile struct {
	path   string
	info   os.FileInfo
	read   bool // it was opened and can hold rows; false with info set when permission was lacking or it is no plain file
	counts bool // it holds an access-control, include or directory line, parsed or not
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
	dirs  []string // each `directory:` the walk resolved
	// entered is whether a `directory:` of this load or an earlier one was a directory Unbound changed into.
	entered map[string]bool
}

func (d aclDeps) changed() bool {
	for _, f := range d.files {
		fi, err := os.Stat(f.path)
		if (err != nil) != (f.info == nil) || (err == nil && !sameFile(f.info, fi)) {
			return true
		}
	}
	for _, dir := range d.dirs {
		if isDir(dir, d.entered) != d.entered[dir] {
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

// counting is the set of files that can change the rules by what they hold.
func (d aclDeps) counting() map[string]bool {
	counts := map[string]bool{}
	for _, f := range d.files {
		if f.counts {
			counts[f.path] = true
		}
	}
	return counts
}

// read is the set of files the load opened.
func (d aclDeps) read() map[string]bool {
	read := map[string]bool{}
	for _, f := range d.files {
		if f.read {
			read[f.path] = true
		}
	}
	return read
}

// unlike names a file of d for which counts holds and that other, the load before or after d, lacks or saw differently;
// "" when there is none. A glob or `directory:` needs no comparison: it matters only through the files the walk opens.
func (d aclDeps) unlike(other aclDeps, counts func(path string) bool) string {
	infos := map[string]os.FileInfo{}
	for _, f := range other.files {
		infos[f.path] = f.info
	}
	for _, f := range d.files {
		if info := infos[f.path]; counts(f.path) && (info == nil || !sameFile(f.info, info)) {
			return f.path
		}
	}
	return ""
}

// confWalker reads an Unbound config the way Unbound does: line by line, an `include:` read where it stands, so
// that of identical prefixes the row read last wins whichever file it is in.
type confWalker struct {
	rows     map[netip.Prefix]ACLAction
	deps     aclDeps
	opened   int
	bytes    int64          // read so far, from every file
	implicit []netip.Prefix // netblocks named by an implicit-allow row; allowed after the walk
	dir      string         // where Unbound stands at this line (its last `directory:` it entered); "" = where it started
	cur      int            // index in deps.files of the file line() is reading
	open     func(path string) (fs.File, error)
}

func newConfWalker(open func(path string) (fs.File, error)) *confWalker {
	return &confWalker{rows: map[netip.Prefix]ACLAction{}, deps: aclDeps{entered: map[string]bool{}}, open: open}
}

// file reads path as a stream (an include can be a DNSBL list of millions of lines). The identity recorded for it
// is taken BEFORE the read: a writer racing the read then changes (mtime, size, mode) against it, so the next
// Refresh reads again instead of serving the torn read it staged. A permission error keeps the stat taken before
// Open, so it is retried only once that stat changes (a chmod included). A file that is not a plain one (or /dev/null)
// or that brings the load over maxACLBytes is an error too, retried once it changes; any other error is one Unbound
// would not start on either.
func (w *confWalker) file(path string, depth int) error {
	if depth > maxACLDepth {
		return fmt.Errorf("%s: includes nest more than %d deep", path, maxACLDepth)
	}
	if w.opened++; w.opened > maxACLFiles {
		return fmt.Errorf("%s: more than %d files included", path, maxACLFiles)
	}
	before, statErr := os.Stat(path)
	f, err := w.open(path)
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
	usable := info.Mode().IsRegular() || isDevNull(info)
	w.deps.files = append(w.deps.files, aclFile{path: path, info: info, read: usable})
	if !usable {
		return fmt.Errorf("%s: not a regular file", path)
	}
	from := w.cur
	w.cur = len(w.deps.files) - 1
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
			line = nil // an over-long last line is skipped too
		}
		if err == io.EOF {
			return w.line(path, depth, line) // Unbound reads a last line no newline ends, too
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

// isDevNull reports whether info is /dev/null, which Unbound reads as an empty file.
func isDevNull(info os.FileInfo) bool {
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}

// cappedReader counts what is read from r towards maxACLBytes of w's load; the read that passes it fails, so a file is
// never taken as ending there.
type cappedReader struct {
	r    io.Reader
	w    *confWalker
	path string
}

func (c cappedReader) Read(p []byte) (int, error) {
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
// on a later line, which Unbound would read, is an error. Its start reads the config as root, which may change into any
// directory, so no mode is checked: a later refresh, run as Unbound's user, then stands where the start did.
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
	ok := isDir(dir, w.deps.entered)
	w.deps.dirs, w.deps.entered[dir] = append(w.deps.dirs, dir), ok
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
	for i := 0; i < len(rest); i++ {
		switch {
		case rest[i] == '\\':
			i++
		case strings.IndexByte(end, rest[i]) >= 0:
			return rest[:i], nil
		}
	}
	if quoted {
		return "", fmt.Errorf("%s: unterminated quote in %q", from, directive)
	}
	return rest, nil
}

// globMeta escapes the characters filepath.Match reads as a pattern.
var globMeta = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// isDir reports whether path is a directory. When this process may not stat it for lack of permission, the answer an
// earlier load got stands, or true when there is none: the first load runs as root, as Unbound's start does, and a
// refresh after the gateway has become Unbound's user must stand where the start did.
func isDir(path string, entered map[string]bool) bool {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrPermission) {
		was, seen := entered[path]
		return was || !seen
	}
	return err == nil && fi.IsDir()
}

// include follows one directive: a quoted or unquoted path (an unquoted one ends at a space, tab or CR, as in Unbound's
// lexer), or a glob (`*`, `?`, `[`) whose matches Unbound reads in sorted order. shortcut: brace and tilde patterns
// fail the load, so the gateway forwards everything; pfSense writes neither.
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
			w.rows[p] = ACLForward
		}
	}
}

// globFiles is filepath.Glob without its leading-dot rule (a wildcard never matches a dot-name the pattern does not
// spell out, as glob(3) does) and without its silence about I/O: a directory it cannot list, whether the pattern spells
// it out or a wildcard names it, fails the walk (issue #3654), where filepath.Glob skips it and the include reads as
// empty. A directory that is not there, is not one, or is a symlink loop matches nothing, as in glob(3): a stray link
// in a directory a `*` names must not fail the include, which would forward the clients its rows deny.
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
