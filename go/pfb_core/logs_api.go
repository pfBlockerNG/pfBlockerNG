package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// logFiles serves the Logs page's file types whose folder Core writes (#4453): ListLogs, ReadLog and ClearLog. The driver
// names a type and a file; Core decides what that type offers, so root never opens a file in Core's folders.
type logFiles struct {
	logDir, dbDir, ccDir string
	asnTable             string // the ASN table the Update loop writes (--asn-table), which SearchASN reads
	geoipDir             string // the GeoIP and the ASN databases, which GeoLookup reads
	cleared              func() // told after a log was emptied; nil without an event log
	shareDir             string // Core's share: the PSL and the SafeSearch lists it ships (#4454); "": neither type

	replaced []string // the logs a journal replaced, which are not served (#4980)
}

// logType is one type of the Logs page: its folder and the files it offers, exact names or name suffixes.
type logType struct {
	dir      string
	names    []string
	suffixes []string // "" offers every file
	clear    bool
	truncate bool // a clear empties the file in place, as the writer keeps it open; otherwise it removes it
}

// The longest tail ReadLog returns (the Logs page shows the last 10000 lines), and the most bytes of it.
const (
	maxLogTail    = 100000
	maxLogPreview = 8 << 20
)

func (l *logFiles) types() map[string]logType {
	db := func(sub ...string) string { return filepath.Join(append([]string{l.dbDir}, sub...)...) }
	list := func(dir string, suffixes ...string) logType {
		return logType{dir: dir, suffixes: suffixes, clear: true}
	}
	types := map[string]logType{
		// the logs Core writes, in its own log folder (issue #4450; the Logs page keeps a copy of these names: pfblockerng_log.php,
		// corelogs); the driver's own stay in the package's
		"corelogs": {dir: l.logDir, names: []string{"pfblockerng.log", "error.log", "dnsbl.log", "dns_reply.log", "py_error.log",
			"extras.log", "dnsbl_parsed_error.log", "ip_parsed_error.log", "maxmind_ver", "ip_block.log", "ip_permit.log", "ip_match.log",
			"unified.log"}, clear: true, truncate: true},
		"masterfiles":  {dir: l.dbDir, names: []string{"masterfile", "mastercat"}},
		"top1m":        {dir: l.dbDir, names: []string{"pfbalexawhitelist.txt"}, clear: true},
		"originallogs": list(db("original"), "orig", "raw"),
		"origdnslogs":  list(db("dnsbl"), "orig", "raw"),
		"dnsbl":        list(db("dnsbl"), "txt", "ip"),
		"denylogs":     list(db("deny"), "txt"),
		"permitlogs":   list(db("permit"), "txt"),
		"matchlogs":    list(db("match"), "txt"),
		"matchgenlogs": list(db("match", "generated"), "txt"),
		"nativelogs":   list(db("native"), "txt"),
		"etiprep":      {dir: db("ET"), suffixes: []string{""}},
	}
	logs := types["corelogs"]
	logs.names = slices.DeleteFunc(logs.names, func(name string) bool { return slices.Contains(l.replaced, name) })
	types["corelogs"] = logs
	if l.logDir == "" { // Core's logs are lines of its output (#5010)
		delete(types, "corelogs")
	}
	if l.shareDir != "" {
		types["psl"] = logType{dir: l.shareDir, names: []string{"dnsbl_psl"}}
		types["safesearch"] = logType{dir: l.shareDir, names: []string{"pfb_dnsbl.doh.conf", "pfb_dnsbl.safesearch.conf",
			"pfb_dnsbl.youtube_restrict.conf", "pfb_dnsbl.youtube_restrictmoderate.conf"}}
	}
	if l.ccDir != "" { // no GeoIP folder: no GeoIP type, never a name read against the working directory
		types["GeoIP"] = logType{dir: l.ccDir, suffixes: []string{"txt"}}
	}
	return types
}

// logParams names a file: a type, the folder of a DNSBL category (type category) and a file name.
type logParams struct {
	Type   string `json:"type"`
	Folder string `json:"folder"`
	Name   string `json:"name"`
}

// plainName is a single path element: no separator, not . or .., not empty.
func plainName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\x00")
}

// resolve is p's type, or an invalid_argument naming the field at fault. A DNSBL category's folder in the database folder
// offers every file, as the page's category types do.
func (l *logFiles) resolve(p logParams) (logType, error) {
	if p.Type == "category" {
		if !plainName(p.Folder) {
			return logType{}, newError(codeInvalidArgument, "no such category folder", fieldError{Field: "folder", Message: "must be one folder name"})
		}
		return logType{dir: filepath.Join(l.dbDir, p.Folder), suffixes: []string{""}}, nil
	}
	if p.Folder != "" {
		return logType{}, newError(codeInvalidArgument, "only a category takes a folder", fieldError{Field: "folder", Message: "must be empty"})
	}
	t, ok := l.types()[p.Type]
	if !ok {
		return logType{}, newError(codeInvalidArgument, "no such log type", fieldError{Field: "type", Message: "is not a type Core serves"})
	}
	return t, nil
}

func (t logType) offers(name string) bool {
	if !plainName(name) {
		return false
	}
	if t.names != nil {
		return slices.Contains(t.names, name)
	}
	return slices.ContainsFunc(t.suffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// file checks name against t, or answers why not.
func (t logType) file(name string) (string, error) {
	if !t.offers(name) {
		return "", newError(codeInvalidArgument, "the type offers no such file", fieldError{Field: "name", Message: "is not a file of this type"})
	}
	return filepath.Join(t.dir, name), nil
}

// openRegular opens path for reading without following a link at its last element, and only a regular file.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, newError(codeNotFound, "no such file")
	}
	if err != nil {
		return nil, nil, newError(codeInvalidArgument, "the file cannot be read: it is no regular file", fieldError{Field: "name", Message: err.Error()})
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		f.Close()
		return nil, nil, newError(codeInvalidArgument, "the file cannot be read: it is no regular file", fieldError{Field: "name", Message: err.Error()})
	}
	return f, st, nil
}

// tailLines is the last n lines of f, at most maxLogPreview bytes of them, and how many lines f holds; a last line without
// a line feed counts. It counts in fixed steps, then reads back from the end, so a file of long lines never fills memory.
func tailLines(ctx context.Context, f interface {
	io.Reader
	io.ReaderAt
}, n int) ([]byte, int, error) {
	buf := make([]byte, 64<<10)
	var size int64
	var last byte
	lines := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		k, err := f.Read(buf)
		if k > 0 {
			lines += bytes.Count(buf[:k], []byte{'\n'})
			size += int64(k)
			last = buf[k-1]
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
	}
	if size > 0 && last != '\n' {
		lines++
	}
	// one byte before a bounded window shows whether the window starts on a line
	start := max(size-maxLogPreview-1, 0)
	data := make([]byte, size-start)
	k, err := f.ReadAt(data, start)
	if err != nil && err != io.EOF {
		return nil, 0, err
	}
	data = data[:k]
	// a file emptied since it was counted reads short, and an empty read has no line to trim
	if size > maxLogPreview && k > 0 {
		// the line the window starts inside is left out, never shown cut, even when it is the only one
		data = data[bytes.IndexByte(data[:len(data)-1], '\n')+1:]
		if len(data) == k {
			data = data[:0]
		}
	}
	// the n-th line feed before the last line's end starts the tail; fewer, and the tail is all that was read
	seen, end := 0, len(data)
	if end > 0 && data[end-1] == '\n' {
		end--
	}
	for i := end - 1; i >= 0; i-- {
		if data[i] == '\n' {
			if seen++; seen == n {
				return data[i+1:], lines, nil
			}
		}
	}
	return data, lines, nil
}

// wrap adds ListLogs, ReadLog and ClearLog, and the GeoIP readers (wrapGeo).
func (l *logFiles) wrap(methods map[string]method) {
	l.wrapGeo(methods)
	methods["ListLogs"] = method{call: func(_ context.Context, params []byte) (any, error) {
		var p logParams
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		t, err := l.resolve(p)
		if err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(t.dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, newError(codeUnavailable, "the folder cannot be read: "+err.Error())
		}
		files := []string{}
		for _, e := range entries {
			if e.Type().IsRegular() && t.offers(e.Name()) {
				files = append(files, e.Name())
			}
		}
		return map[string][]string{"files": files}, nil // ReadDir sorts by name
	}}
	methods["ReadLog"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			logParams
			Tail int `json:"tail"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if p.Tail < 0 || p.Tail > maxLogTail {
			return nil, newError(codeInvalidArgument, "the tail is out of range", fieldError{Field: "tail", Message: "must be 0 (the whole file) to 100000"})
		}
		t, err := l.resolve(p.logParams)
		if err != nil {
			return nil, err
		}
		path, err := t.file(p.Name)
		if err != nil {
			return nil, err
		}
		f, st, err := openRegular(path)
		if err != nil {
			return nil, err
		}
		if p.Tail == 0 {
			return &bodyStream{f: f, size: st.Size()}, nil
		}
		defer f.Close()
		data, lines, err := tailLines(ctx, f, p.Tail)
		if err != nil {
			return nil, newError(codeUnavailable, "the file cannot be read: "+err.Error())
		}
		return struct {
			Data  []byte `json:"data"`
			Lines int    `json:"lines"`
		}{data, lines}, nil
	}}
	methods["ClearLog"] = method{mutating: true, call: func(_ context.Context, params []byte) (any, error) {
		var p struct {
			RequestID string `json:"requestId"`
			logParams
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		t, err := l.resolve(p.logParams)
		if err != nil {
			return nil, err
		}
		if !t.clear {
			return nil, newError(codeInvalidArgument, "this type is never cleared", fieldError{Field: "type", Message: "offers no clear"})
		}
		path, err := t.file(p.Name)
		if err != nil {
			return nil, err
		}
		if t.truncate {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err == nil {
				err = f.Close()
			}
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, newError(codeUnavailable, "the file cannot be emptied: "+err.Error())
			}
			if l.cleared != nil {
				l.cleared()
			}
		} else if err := syscall.Unlink(path); err != nil && !errors.Is(err, fs.ErrNotExist) { // a file or a link, never a folder
			return nil, newError(codeUnavailable, "the file cannot be removed: "+err.Error())
		}
		return map[string]bool{"cleared": true}, nil
	}}
}
