package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// logRig is Core's log, database and GeoIP country folders, with the Logs page's methods over them.
type logRig struct {
	logDir, dbDir, ccDir string
	methods              map[string]method
}

func newLogRig(t *testing.T) *logRig {
	t.Helper()
	root := t.TempDir()
	r := &logRig{logDir: filepath.Join(root, "log"), dbDir: filepath.Join(root, "db"), ccDir: filepath.Join(root, "cc"),
		methods: map[string]method{}}
	for _, d := range []string{r.logDir, r.dbDir, r.ccDir, filepath.Join(r.dbDir, "deny"), filepath.Join(r.dbDir, "match", "generated")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	(&logFiles{logDir: r.logDir, dbDir: r.dbDir, ccDir: r.ccDir}).wrap(r.methods)
	return r
}

func (r *logRig) write(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func (r *logRig) call(t *testing.T, name, params string) (any, error) {
	t.Helper()
	m, ok := r.methods[name]
	if !ok {
		t.Fatalf("Core serves no %s", name)
	}
	return m.call(context.Background(), []byte(params))
}

func apiCode(err error) string {
	var e *apiError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func asJSON(t *testing.T, v any, into any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

func TestListLogsListsOnlyTheFilesOfTheType(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(r.dbDir, "deny", "b_v4.txt"), "")
	r.write(t, filepath.Join(r.dbDir, "deny", "a_v4.txt"), "")
	r.write(t, filepath.Join(r.dbDir, "deny", "a_v4.orig"), "")
	if err := os.Mkdir(filepath.Join(r.dbDir, "deny", "sub.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.write(t, filepath.Join(r.logDir, "dnsbl.log"), "")
	r.write(t, filepath.Join(r.logDir, "maxmind_ver"), "")
	r.write(t, filepath.Join(r.logDir, "wizard.log"), "") // the driver's: never Core's to list
	r.write(t, filepath.Join(r.dbDir, "ads", "list.raw"), "")
	for _, c := range []struct{ params, want string }{
		{`{"type":"denylogs"}`, "a_v4.txt b_v4.txt"},
		{`{"type":"corelogs"}`, "dnsbl.log maxmind_ver"},
		{`{"type":"category","folder":"ads"}`, "list.raw"},
		{`{"type":"permitlogs"}`, ""}, // a folder not made yet lists nothing
	} {
		got, err := r.call(t, "ListLogs", c.params)
		if err != nil {
			t.Fatalf("ListLogs %s: %v", c.params, err)
		}
		var reply struct {
			Files []string `json:"files"`
		}
		asJSON(t, got, &reply)
		if strings.Join(reply.Files, " ") != c.want {
			t.Errorf("ListLogs %s = %q, want %q", c.params, reply.Files, c.want)
		}
	}
}

func TestReadLogTailsTheLastLinesAndCountsThemAll(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(r.logDir, "extras.log"), "one\ntwo\nthree\nfour")
	got, err := r.call(t, "ReadLog", `{"type":"corelogs","name":"extras.log","tail":2}`)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Data  []byte `json:"data"`
		Lines int    `json:"lines"`
	}
	asJSON(t, got, &reply)
	if string(reply.Data) != "three\nfour" || reply.Lines != 4 {
		t.Errorf("tail = %q of %d lines, want the last two of 4", reply.Data, reply.Lines)
	}
	got, err = r.call(t, "ReadLog", `{"type":"corelogs","name":"extras.log","tail":10}`)
	if err != nil {
		t.Fatal(err)
	}
	asJSON(t, got, &reply)
	if string(reply.Data) != "one\ntwo\nthree\nfour" || reply.Lines != 4 {
		t.Errorf("tail = %q of %d lines, want the whole file of 4", reply.Data, reply.Lines)
	}
}

func TestReadLogWithoutATailStreamsTheWholeFile(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(r.ccDir, "Europe_v4.txt"), "1.2.3.0/24\n")
	got, err := r.call(t, "ReadLog", `{"type":"GeoIP","name":"Europe_v4.txt"}`)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := got.(*bodyStream)
	if !ok {
		t.Fatalf("reply %T, want a streamed body", got)
	}
	defer b.f.Close()
	body, _ := io.ReadAll(b.f)
	if string(body) != "1.2.3.0/24\n" || b.size != int64(len(body)) {
		t.Errorf("body %q of size %d, want the file", body, b.size)
	}
}

// A name the type does not offer, a path out of its folder or a link is never read: root asks, Core decides.
func TestReadLogRefusesWhatTheTypeDoesNotOffer(t *testing.T) {
	r := newLogRig(t)
	secret := r.write(t, filepath.Join(r.dbDir, "secret.txt"), "secret")
	r.write(t, filepath.Join(r.logDir, "wizard.log"), "driver's")
	if err := os.Symlink(secret, filepath.Join(r.dbDir, "deny", "link.txt")); err != nil {
		t.Fatal(err)
	}
	for _, params := range []string{
		`{"type":"denylogs","name":"../secret.txt"}`,
		`{"type":"denylogs","name":"link.txt"}`,
		`{"type":"denylogs","name":"x.orig"}`,
		`{"type":"corelogs","name":"wizard.log"}`,
		`{"type":"category","folder":"..","name":"secret.txt"}`,
		`{"type":"category","folder":"deny/..","name":"secret.txt"}`,
		`{"type":"nosuch","name":"secret.txt"}`,
	} {
		got, err := r.call(t, "ReadLog", params)
		if b, ok := got.(*bodyStream); ok {
			b.f.Close()
		}
		if err == nil || (apiCode(err) != codeInvalidArgument && apiCode(err) != codeNotFound) {
			t.Errorf("ReadLog %s = %v, want invalid_argument or not_found", params, err)
		}
	}
	if _, err := r.call(t, "ReadLog", `{"type":"denylogs","name":"gone.txt"}`); apiCode(err) != codeNotFound {
		t.Errorf("a missing file = %v, want not_found", err)
	}
}

func TestClearLogEmptiesALogAndRemovesAListFile(t *testing.T) {
	r := newLogRig(t)
	pyErr := r.write(t, filepath.Join(r.logDir, "py_error.log"), "trace\n")
	deny := r.write(t, filepath.Join(r.dbDir, "deny", "a_v4.txt"), "1.2.3.4\n")
	master := r.write(t, filepath.Join(r.dbDir, "masterfile"), "x\n")
	if _, err := r.call(t, "ClearLog", `{"requestId":"r1","type":"corelogs","name":"py_error.log"}`); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(pyErr); err != nil || st.Size() != 0 {
		t.Errorf("py_error.log %v %v, want it kept and empty", st, err)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"r2","type":"denylogs","name":"a_v4.txt"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(deny); !os.IsNotExist(err) {
		t.Errorf("deny file %v, want it removed", err)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"r3","type":"denylogs","name":"a_v4.txt"}`); err != nil {
		t.Errorf("clearing a file already gone = %v, want done", err)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"r4","type":"masterfiles","name":"masterfile"}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("clearing a masterfile = %v, want invalid_argument", err)
	}
	if b, _ := os.ReadFile(master); string(b) != "x\n" {
		t.Errorf("masterfile %q, want it untouched", b)
	}
	if !r.methods["ClearLog"].mutating || r.methods["ReadLog"].mutating || r.methods["ListLogs"].mutating {
		t.Error("ClearLog must be the one mutating method")
	}
}

// The events' writer is told of a cleared log (#4725), but not of a removed list or of a clear that was refused.
func TestClearLogTellsTheWriterOfAClearedLog(t *testing.T) {
	r := newLogRig(t)
	told := 0
	(&logFiles{logDir: r.logDir, dbDir: r.dbDir, cleared: func() { told++ }}).wrap(r.methods)
	r.write(t, filepath.Join(r.logDir, "ip_block.log"), "row\n")
	r.write(t, filepath.Join(r.dbDir, "deny", "a_v4.txt"), "192.0.2.1\n")
	_, _ = r.call(t, "ClearLog", `{"requestId":"r1","type":"corelogs","name":"no.log"}`)
	_, _ = r.call(t, "ClearLog", `{"requestId":"r2","type":"denylogs","name":"a_v4.txt"}`)
	if told != 0 {
		t.Errorf("told %d times of no cleared log", told)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"r3","type":"corelogs","name":"ip_block.log"}`); err != nil || told != 1 {
		t.Errorf("told %d times, %v; want once", told, err)
	}
}

func TestEveryLogTypeNamesAFolderOfCore(t *testing.T) {
	l := &logFiles{logDir: "/l", dbDir: "/d", ccDir: "/c"}
	for id, ty := range l.types() {
		if !slices.ContainsFunc([]string{"/l", "/d", "/c"}, func(d string) bool { return ty.dir == d || strings.HasPrefix(ty.dir, d+"/") }) {
			t.Errorf("type %s reads %s, outside Core's folders", id, ty.dir)
		}
	}
}

// A category folder is one folder inside the database folder: "." and ".." are refused, never read as a missing file.
func TestACategoryFolderNeverLeavesTheDatabaseFolder(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(filepath.Dir(r.dbDir), "secret.txt"), "secret")
	r.write(t, filepath.Join(r.dbDir, "secret.txt"), "secret")
	for _, folder := range []string{"..", "."} {
		for name, params := range map[string]string{
			"ListLogs": `{"type":"category","folder":"` + folder + `"}`,
			"ReadLog":  `{"type":"category","folder":"` + folder + `","name":"secret.txt","tail":1}`,
		} {
			_, err := r.call(t, name, params)
			if apiCode(err) != codeInvalidArgument {
				t.Errorf("%s of folder %q = %v, want invalid_argument", name, folder, err)
			}
		}
	}
}

// The guards on what Core opens: each refuses on its own.
func TestLogGuardsRefuseLinksOtherFilesAndBadParameters(t *testing.T) {
	r := newLogRig(t)
	target := r.write(t, filepath.Join(r.dbDir, "target"), "kept\n")
	if err := os.Symlink(target, filepath.Join(r.logDir, "extras.log")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"g1","type":"corelogs","name":"extras.log"}`); err == nil {
		t.Error("clearing a log that is a link succeeded")
	}
	if b, _ := os.ReadFile(target); string(b) != "kept\n" {
		t.Errorf("a clear through a link emptied its target: %q", b)
	}
	if err := syscall.Mkfifo(filepath.Join(r.logDir, "dnsbl.log"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.call(t, "ReadLog", `{"type":"corelogs","name":"dnsbl.log","tail":1}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("reading a FIFO = %v, want invalid_argument", err)
	}
	r.write(t, filepath.Join(r.logDir, "py_error.log"), "x\n")
	for _, params := range []string{
		`{"type":"corelogs","name":"py_error.log","tail":100001}`,
		`{"type":"corelogs","name":"py_error.log","tail":-1}`,
		`{"type":"corelogs","folder":"x","name":"py_error.log","tail":1}`,
	} {
		if _, err := r.call(t, "ReadLog", params); apiCode(err) != codeInvalidArgument {
			t.Errorf("ReadLog %s = %v, want invalid_argument", params, err)
		}
	}
	if _, ok := (&logFiles{logDir: r.logDir, dbDir: r.dbDir}).types()["GeoIP"]; ok {
		t.Error("a Core without a GeoIP folder offers the GeoIP type")
	}
}

// A clear removes a file, never a folder.
func TestClearLogNeverRemovesAFolder(t *testing.T) {
	r := newLogRig(t)
	dir := filepath.Join(r.dbDir, "deny", "sub.txt")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"f1","type":"denylogs","name":"sub.txt"}`); err == nil {
		t.Error("clearing a folder succeeded")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Errorf("the folder is gone: %v", err)
	}
}

// Every log Core writes is listed, and nothing else in the log folder.
func TestListLogsListsEveryLogCoreWrites(t *testing.T) {
	r := newLogRig(t)
	// issue #4450: Core's log folder is its own, its main log and its error log included
	want := []string{"dns_reply.log", "dnsbl.log", "dnsbl_parsed_error.log", "error.log", "extras.log", "ip_block.log", "ip_match.log",
		"ip_parsed_error.log", "ip_permit.log", "maxmind_ver", "pfblockerng.log", "py_error.log", "unified.log"}
	for _, name := range append([]string{"wizard.log"}, want...) {
		r.write(t, filepath.Join(r.logDir, name), "")
	}
	got, err := r.call(t, "ListLogs", `{"type":"corelogs"}`)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Files []string `json:"files"`
	}
	asJSON(t, got, &reply)
	if !slices.Equal(reply.Files, want) {
		t.Errorf("files = %q, want %q", reply.Files, want)
	}
}

// A file the type does not offer is refused although it exists.
func TestReadLogRefusesAnExistingFileOfAnotherSuffix(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(r.dbDir, "deny", "x.orig"), "1.2.3.4\n")
	if _, err := r.call(t, "ReadLog", `{"type":"denylogs","name":"x.orig","tail":1}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("ReadLog of deny/x.orig = %v, want invalid_argument", err)
	}
}

// A Core log is emptied in place: its writer's open file is still the file at its path.
func TestClearLogEmptiesTheOpenFileInPlace(t *testing.T) {
	r := newLogRig(t)
	path := r.write(t, filepath.Join(r.logDir, "py_error.log"), "trace\n")
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := r.call(t, "ClearLog", `{"requestId":"p1","type":"corelogs","name":"py_error.log"}`); err != nil {
		t.Fatal(err)
	}
	open, err := writer.Stat()
	if err != nil {
		t.Fatal(err)
	}
	now, err := os.Stat(path)
	if err != nil || !os.SameFile(open, now) || now.Size() != 0 {
		t.Errorf("py_error.log %v %v, want the writer's file, emptied", now, err)
	}
}

// A preview holds at most 8 MiB of the file, however long its lines, and stops when its caller goes away.
func TestReadLogBoundsWhatAPreviewHolds(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(r.dbDir, "original", "big.raw"), string(bytes.Repeat([]byte("x"), 20<<20)))
	got, err := r.call(t, "ReadLog", `{"type":"originallogs","name":"big.raw","tail":10}`)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Data  []byte `json:"data"`
		Lines int    `json:"lines"`
	}
	asJSON(t, got, &reply)
	// a preview holds whole lines only, so a line longer than 8 MiB is left out and the page says it shows none
	if len(reply.Data) != 0 || reply.Lines != 1 {
		t.Errorf("preview of %d bytes and %d lines, want none of the one 20 MiB line", len(reply.Data), reply.Lines)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.methods["ReadLog"].call(ctx, []byte(`{"type":"originallogs","name":"big.raw","tail":10}`)); err == nil {
		t.Error("a preview whose caller went away was still read")
	}
}

func TestAPreviewOfLongLinesStartsOnALine(t *testing.T) {
	r := newLogRig(t)
	line := func(c byte, n int) string { return strings.Repeat(string(c), n-1) + "\n" }
	for _, tc := range []struct {
		name, body, want string
		lines            int
	}{
		// the 8 MiB window starts inside b's line: b is left out, not shown cut
		{"mid.raw", line('a', 3<<20) + line('b', 3<<20) + line('c', 3<<20) + line('d', 3<<20), line('c', 3<<20) + line('d', 3<<20), 4},
		// one line one byte over the cap: left out, though the window starts at the file's first byte
		{"cap.raw", line('a', 8<<20+1), "", 1},
		// the window starts exactly on b's line: b is shown whole
		{"edge.raw", line('a', 4<<20) + line('b', 4<<20) + line('c', 4<<20), line('b', 4<<20) + line('c', 4<<20), 3},
	} {
		r.write(t, filepath.Join(r.dbDir, "original", tc.name), tc.body)
		got, err := r.call(t, "ReadLog", `{"type":"originallogs","name":"`+tc.name+`","tail":10}`)
		if err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Data  []byte `json:"data"`
			Lines int    `json:"lines"`
		}
		asJSON(t, got, &reply)
		if reply.Lines != tc.lines {
			t.Errorf("%s: %d lines, want the whole file's %d", tc.name, reply.Lines, tc.lines)
		}
		if string(reply.Data) != tc.want {
			t.Errorf("%s: preview of %d bytes starting %q, want the %d bytes of the whole lines in its window", tc.name, len(reply.Data), reply.Data[:1], len(tc.want))
		}
	}
}

func TestAPreviewPastItsDeadlineIsUnavailable(t *testing.T) {
	r := newLogRig(t)
	r.write(t, filepath.Join(r.dbDir, "original", "a.raw"), "a\n")
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := r.methods["ReadLog"].call(ctx, []byte(`{"type":"originallogs","name":"a.raw","tail":10}`))
	if apiCode(err) != codeUnavailable {
		t.Errorf("a preview past its deadline failed with %v, want %s", err, codeUnavailable)
	}
}

// shortRead counts like a file of n bytes, then finds it emptied before its tail is read, as a ClearLog between the two does.
type shortRead struct{ n int }

func (r *shortRead) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, io.EOF
	}
	k := min(len(p), r.n)
	for i := range p[:k] {
		p[i] = 'x'
	}
	r.n -= k
	return k, nil
}

func (r *shortRead) ReadAt([]byte, int64) (int, error) { return 0, io.EOF }

func TestAPreviewOfAFileEmptiedMeanwhileHoldsNothing(t *testing.T) {
	data, lines, err := tailLines(context.Background(), &shortRead{n: 8<<20 + 2}, 10)
	if err != nil || len(data) != 0 || lines != 1 {
		t.Errorf("got %d bytes, %d lines, %v; want an empty preview of the counted line", len(data), lines, err)
	}
}

// WHEN the Logs page asks for the PSL or a SafeSearch list THEN Core reads them from its own share (#4454), read-only: no
// other file there, and no clear.
func TestTheLogsPageReadsTheShareCoreShipsReadOnly(t *testing.T) {
	share := t.TempDir()
	methods := map[string]method{}
	(&logFiles{logDir: t.TempDir(), dbDir: t.TempDir(), shareDir: share}).wrap(methods)
	r := &logRig{methods: methods}
	r.write(t, filepath.Join(share, "dnsbl_psl"), "com\n")
	r.write(t, filepath.Join(share, "pfb_dnsbl.safesearch.conf"), "local-data\n")
	r.write(t, filepath.Join(share, "other.conf"), "secret")
	for params, want := range map[string]string{`{"type":"psl","name":"dnsbl_psl"}`: "com\n",
		`{"type":"safesearch","name":"pfb_dnsbl.safesearch.conf"}`: "local-data\n"} {
		got, err := r.call(t, "ReadLog", params)
		if err != nil {
			t.Fatalf("ReadLog %s: %v", params, err)
		}
		b, ok := got.(*bodyStream)
		if !ok {
			t.Fatalf("ReadLog %s: reply %T, want a streamed body", params, got)
		}
		body, _ := io.ReadAll(b.f)
		b.f.Close()
		if string(body) != want {
			t.Errorf("ReadLog %s = %q, want %q", params, body, want)
		}
	}
	if got, err := r.call(t, "ReadLog", `{"type":"safesearch","name":"other.conf"}`); apiCode(err) != codeInvalidArgument {
		if b, ok := got.(*bodyStream); ok {
			b.f.Close()
		}
		t.Errorf("ReadLog of another file in the share = %v, want invalid_argument", err)
	}
	got, err := r.call(t, "ListLogs", `{"type":"safesearch"}`)
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Files []string `json:"files"`
	}
	asJSON(t, got, &listed)
	if !slices.Equal(listed.Files, []string{"pfb_dnsbl.safesearch.conf"}) {
		t.Errorf("ListLogs safesearch = %q, want the shipped list alone", listed.Files)
	}
	if _, err := r.call(t, "ClearLog", `{"requestId":"r1","type":"psl","name":"dnsbl_psl"}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("ClearLog of the PSL = %v, want invalid_argument", err)
	}
	// Without a share, as when Core cannot find its own install, neither type exists
	if _, ok := (&logFiles{logDir: "/l", dbDir: "/d"}).types()["psl"]; ok {
		t.Error("the psl type exists without a share")
	}
}

// The safesearch type offers exactly the SafeSearch lists the package ships in Core's share.
func TestTheSafeSearchTypeOffersTheListsTheShareShips(t *testing.T) {
	shipped, err := filepath.Glob("../../src/usr/local/pkg/pfblockerng/core/share/pfb_dnsbl*.conf")
	if err != nil || len(shipped) == 0 {
		t.Fatalf("no SafeSearch list shipped: %v", err)
	}
	for i, p := range shipped {
		shipped[i] = filepath.Base(p)
	}
	slices.Sort(shipped) // Glob's order is not part of its contract
	offered := slices.Sorted(slices.Values((&logFiles{shareDir: "/s"}).types()["safesearch"].names))
	if !slices.Equal(offered, shipped) {
		t.Errorf("safesearch offers %q, the share ships %q", offered, shipped)
	}
}
