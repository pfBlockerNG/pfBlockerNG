package unboundacl

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

const allowTen, denyTen = "access-control: 10.0.0.0/8 allow\n", "access-control: 10.0.0.0/8 deny\n"

// atOnce runs read, which may meet something with no end or no writer: a read that does not return is reported.
func atOnce(t *testing.T, read func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); read() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("STUCK: the walker waits for a file that is no plain one")
	}
}

func makePipe(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

// ten is the action the section has for 10.0.0.0/8, "" for none.
func ten(w *Walker) platform.ACLAction {
	for _, r := range w.Section().Rows {
		if r.Netblock.String() == "10.0.0.0/8" {
			return r.Action
		}
	}
	return ""
}

// Scenario (#6167): what an include names is no plain file.
//
// Given a good walk, when the config comes to include a pipe, a device or a folder, by name, by a pattern or behind a link,
// then the walk returns at once, the last good rows stay, and it is logged once and not walked again until that changes;
// and given no good walk before it, then the section is failed.
func TestAnIncludeThatIsNoPlainFileFailsTheWalkAtOnce(t *testing.T) {
	for _, c := range []struct {
		name, include, says string
		make                func(t *testing.T, dir string)
	}{
		{"a pipe", "{dir}/inc.conf", "not a regular file", func(t *testing.T, dir string) { makePipe(t, filepath.Join(dir, "inc.conf")) }},
		{"a pipe a pattern matches", "{dir}/openvpn.*.conf", "not a regular file", func(t *testing.T, dir string) { makePipe(t, filepath.Join(dir, "openvpn.a.conf")) }},
		{"a link to a pipe", "{dir}/inc.conf", "not a regular file", func(t *testing.T, dir string) {
			makePipe(t, filepath.Join(dir, "pipe"))
			if err := os.Symlink(filepath.Join(dir, "pipe"), filepath.Join(dir, "inc.conf")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a device with no end", "/dev/zero", "not a regular file", func(*testing.T, string) {}},
		{"a folder", "{dir}/inc.conf", "not a regular file", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "inc.conf"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := confTree(t, map[string]string{"unbound.conf": denyTen})
			conf, log := filepath.Join(dir, "unbound.conf"), &capturedLog{}
			w := New(conf, log.logf)
			if ten(w) != platform.Deny {
				t.Fatalf("before-state: %+v, want the deny row", w.Section())
			}
			c.make(t, dir)
			rewriteFile(t, conf, allowTen+"include: "+strings.ReplaceAll(c.include, "{dir}", dir)+"\n")
			atOnce(t, func() { w.Refresh() })
			if ten(w) != platform.Deny {
				t.Errorf("after it: %+v, want the last good row", w.Section())
			}
			atOnce(t, func() {
				if w.Refresh() {
					t.Error("it is walked again though nothing changed")
				}
			})
			if n := strings.Count(log.joined(), c.says); n != 1 {
				t.Errorf("%q logged %d times, want once; log:\n%s", c.says, n, log.joined())
			}
			atOnce(t, func() {
				if s := New(conf, t.Logf).Section(); s.State != platform.Failed {
					t.Errorf("a first walk: %+v, want failed", s)
				}
			})
		})
	}
}

func TestAConfigThatIsAPipeFailsTheWalkAtOnceUntilItIsAFile(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	makePipe(t, conf)
	var w *Walker
	atOnce(t, func() { w = New(conf, t.Logf) })
	if s := w.Section(); s.State != platform.Failed {
		t.Fatalf("section %+v, want failed", s)
	}
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(denyTen), 0o644); err != nil {
		t.Fatal(err)
	}
	if !w.Refresh() || w.Section().State != platform.Failed {
		t.Fatalf("before the new file settles: %+v, want the failed section", w.Section())
	}
	if !w.Refresh() || ten(w) != platform.Deny {
		t.Errorf("a file in its place: %+v, want its row", w.Section())
	}
}

// Unbound reads /dev/null as an empty file, and follows a link to a plain one.
func TestDevNullAndALinkToAPlainFileAreRead(t *testing.T) {
	dir := confTree(t, map[string]string{"unbound.conf": "include: /dev/null\ninclude: {dir}/link.conf\n", "elsewhere/rows": denyTen})
	if err := os.Symlink(filepath.Join(dir, "elsewhere", "rows"), filepath.Join(dir, "link.conf")); err != nil {
		t.Fatal(err)
	}
	if w := New(filepath.Join(dir, "unbound.conf"), t.Logf); ten(w) != platform.Deny {
		t.Errorf("section %+v, want the linked file's row", w.Section())
	}
}

// The listing of a pattern's folder opens it by name, after the check that it is one.
func TestListingAPipeDoesNotWait(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	makePipe(t, pipe)
	atOnce(t, func() {
		if names, err := readDirNames(pipe); err == nil {
			t.Errorf("listed %q, want an error", names)
		}
	})
}

// Scenario (#6167): one walk reads at most 256 MiB, the config and its includes together, and takes nothing of more than that.
func TestTheBytesOfOneWalkAreBounded(t *testing.T) {
	for _, c := range []struct {
		name  string
		files int
		over  int64
	}{{"one file at the limit", 1, 0}, {"one file a byte over", 1, 1}, {"three files at the limit", 3, 0}, {"three files a byte over", 3, 1}} {
		t.Run(c.name, func(t *testing.T) {
			dir := confTree(t, map[string]string{"unbound.conf": allowTen + "include: {dir}/*.inc\n"})
			conf := filepath.Join(dir, "unbound.conf")
			head, err := os.Stat(conf)
			if err != nil {
				t.Fatal(err)
			}
			left := 256<<20 + c.over - head.Size()
			for i := range c.files {
				size := left / int64(c.files-i)
				left -= size
				f, err := os.Create(filepath.Join(dir, string(rune('a'+i))+".inc"))
				if err != nil {
					t.Fatal(err)
				}
				// a hole, which reads as one over-long line, then the row
				_, err = f.WriteAt([]byte("\n"+denyTen), size-int64(len(denyTen))-1)
				if cerr := f.Close(); err != nil || cerr != nil {
					t.Fatal(err, cerr)
				}
			}
			log := &capturedLog{}
			w := New(conf, log.logf)
			if c.over == 0 {
				if ten(w) != platform.Deny {
					t.Errorf("section %+v, want the last file's row; log:\n%s", w.Section(), log.joined())
				}
			} else if w.Section().State != platform.Failed || !strings.Contains(log.joined(), "more than 268435456 bytes") {
				t.Errorf("section %+v, want failed; log:\n%s", w.Section(), log.joined())
			}
		})
	}
}

// The bytes read count, not the size the file had when it was opened: one that grows past the limit while it is read fails too.
func TestAFileThatGrowsOverTheLimitWhileItIsReadFailsTheWalk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inc.conf")
	if err := os.WriteFile(path, []byte(denyTen), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := newConfWalker()
	r := cappedReader{f, w, path}
	if _, err := r.Read(make([]byte, 1)); err != nil {
		t.Fatalf("before it grows: %v", err)
	}
	w.bytes = 256<<20 - int64(len(denyTen)) // the rest of what the file held then would fit
	if err := os.WriteFile(path, []byte(denyTen+denyTen), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(make([]byte, 1<<10)); err == nil || !strings.Contains(err.Error(), "more than 268435456 bytes") {
		t.Errorf("after it grew: error %v, want one that names the limit", err)
	}
}

// A reader with a large buffer, as io.ReadAll has, is not given more than one byte over the limit.
func TestAReadStopsOneByteOverTheLimit(t *testing.T) {
	w := newConfWalker()
	w.bytes = 256<<20 - 10
	source := strings.NewReader(strings.Repeat("#", 1<<10))
	r := cappedReader{source, w, "inc.conf"}
	for range 2 {
		if _, err := r.Read(make([]byte, 1<<10)); err == nil || !strings.Contains(err.Error(), "more than 268435456 bytes") {
			t.Errorf("error %v, want one that names the limit", err)
		}
	}
	if read := 1<<10 - source.Len(); read != 11 {
		t.Errorf("read %d bytes with 10 left, want 11", read)
	}
}

// Without its check, a pipe that a process holds open for writing would be waited on, and a device read up to the limit.
func TestReadConfTakesOnlyAPlainFile(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	makePipe(t, pipe)
	writer, err := os.OpenFile(pipe, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	for _, path := range []string{pipe, "/dev/zero"} {
		atOnce(t, func() {
			if _, err := ReadConf(path); err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("%s: error %v, want one that says what it is", path, err)
			}
		})
	}
}
