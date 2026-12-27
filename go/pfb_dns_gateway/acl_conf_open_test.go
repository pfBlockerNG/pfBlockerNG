package main

// What the ACL reader does with a config file or include that is not a plain file, or with more bytes than one load reads.

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// wantACLBytes is the most one load reads, the config and its includes together.
const wantACLBytes = 256 << 20

func makePipe(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

// withoutWaiting runs read, which may meet the pipe at path. A read that waits for a writer is let go and reported.
func withoutWaiting(t *testing.T, path string, read func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		read()
	}()
	select {
	case <-done:
		return
	case <-time.After(5 * time.Second):
	}
	for range 100 { // each open that waits returns, and its read finds the end
		if f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
		select {
		case <-done:
			t.Fatalf("STUCK: the ACL reader waited for a writer of the pipe %s", path)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("STUCK: the ACL reader still waits for a writer of the pipe %s", path)
}

func TestACLPipeFailsTheFirstLoadAtOnce(t *testing.T) {
	const head = "access-control: 10.0.0.0/8 deny\n"
	for _, c := range []struct{ name, conf, pipe, link string }{
		{"named include", head + "include: {dir}/inc.conf\n", "inc.conf", ""},
		{"match of a pattern", head + "include: {dir}/openvpn.*.conf\n", "openvpn.client.conf", ""},
		{"link to a pipe", head + "include: {dir}/inc.conf\n", "pipe", "inc.conf"},
		{"the config itself", "", "unbound.conf", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{}
			if c.conf != "" {
				files["unbound.conf"] = c.conf
			}
			dir := confTree(t, files)
			pipe, named := filepath.Join(dir, c.pipe), filepath.Join(dir, c.pipe)
			makePipe(t, pipe)
			if c.link != "" {
				named = filepath.Join(dir, c.link)
				if err := os.Symlink(pipe, named); err != nil {
					t.Fatal(err)
				}
			}
			log := &capturedLog{}
			var a *ACL
			withoutWaiting(t, pipe, func() { a = NewACL(filepath.Join(dir, "unbound.conf"), log.logf) })
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLForward, "192.0.2.1": ACLForward})
			withoutWaiting(t, pipe, func() {
				if settle(a) {
					t.Error("Refresh() with the same pipe there: got changed=true, want false")
				}
			})
			if want := named + ": not a regular file; forwarding every query"; log.count() != 1 || !strings.Contains(log.joined(), want) {
				t.Errorf("want one log line with %q; log:\n%s", want, log.joined())
			}
		})
	}
}

// The config is edited in the same second, so a reader that skipped the pipe would allow the denied client.
func TestACLPipeAfterAGoodLoadKeepsTheLastGoodRulesUntilItIsAFile(t *testing.T) {
	a, dir, log := newACLTree(t, map[string]string{
		"unbound.conf":        "access-control: 10.0.0.0/8 deny\ninclude: {dir}/openvpn.*.conf\n",
		"openvpn.client.conf": "access-control: 10.1.0.0/16 refuse\n",
	})
	lastGood := map[string]ACLAction{"10.1.1.1": ACLRefuse, "10.2.1.1": ACLDrop, "192.0.2.1": ACLRefuse}
	checkAll(t, a, lastGood)

	inc := filepath.Join(dir, "openvpn.client.conf")
	if err := os.Remove(inc); err != nil {
		t.Fatal(err)
	}
	makePipe(t, inc)
	rewriteFile(t, filepath.Join(dir, "unbound.conf"), "access-control: 10.0.0.0/8 allow\ninclude: "+dir+"/openvpn.*.conf\n")
	withoutWaiting(t, inc, func() { settle(a) })
	checkAll(t, a, lastGood)
	if want := inc + ": not a regular file; keeping the last good rules"; strings.Count(log.joined(), want) != 1 {
		t.Errorf("want %q logged once; log:\n%s", want, log.joined())
	}

	if err := os.Remove(inc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inc, []byte("access-control: 10.1.0.0/16 deny\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	settle(a)
	checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLDrop, "10.2.1.1": ACLForward, "192.0.2.1": ACLRefuse})
}

// endAtFirstRead is a file that ends at once and records that it was read.
type endAtFirstRead struct {
	fs.File
	read *bool
}

func (f endAtFirstRead) Read([]byte) (int, error) {
	*f.read = true
	return 0, io.EOF
}

// /dev/zero has no end, so its read is replaced: a reader that takes it for a file sees an empty one.
func TestACLDeviceFailsTheLoadUnread(t *testing.T) {
	const good = "access-control: 10.0.0.0/8 deny\n"
	for _, include := range []string{"/dev/zero", "/dev/zer[o]"} {
		t.Run(strings.TrimPrefix(include, "{dir}/"), func(t *testing.T) {
			read := false
			watched := func(open func(string) (fs.File, error)) func(string) (fs.File, error) {
				return func(path string) (fs.File, error) {
					f, err := open(path)
					if path == "/dev/zero" && err == nil {
						f = endAtFirstRead{f, &read}
					}
					return f, err
				}
			}
			a, dir, log := newACLTree(t, map[string]string{"unbound.conf": good})
			checkLookup(t, a, "10.1.1.1", ACLDrop) // before-state
			a.open = watched(a.open)
			rewriteFile(t, filepath.Join(dir, "unbound.conf"), "access-control: 10.0.0.0/8 allow\ninclude: "+include+"\n")
			settle(a)
			checkLookup(t, a, "10.1.1.1", ACLDrop)
			if want := "/dev/zero: not a regular file; keeping the last good rules"; strings.Count(log.joined(), want) != 1 {
				t.Errorf("want %q logged once; log:\n%s", want, log.joined())
			}

			dir = confTree(t, map[string]string{"unbound.conf": good + "include: " + include + "\n"})
			first := &ACL{path: filepath.Join(dir, "unbound.conf"), logf: t.Logf, open: a.open}
			first.Refresh()
			checkLookup(t, first, "10.1.1.1", ACLForward)
			if read {
				t.Error("the device was read, want it refused before that")
			}
		})
	}
}

// Unbound takes /dev/null for an empty file, and so does the gateway.
func TestACLDevNullIsAnEmptyInclude(t *testing.T) {
	for _, include := range []string{os.DevNull, "/dev/nul[l]", "{dir}/link.conf"} {
		t.Run(strings.TrimPrefix(include, "{dir}/"), func(t *testing.T) {
			dir := confTree(t, map[string]string{
				"unbound.conf": "access-control: 10.0.0.0/8 deny\ninclude: " + include + "\naccess-control: 10.1.0.0/16 refuse\n",
			})
			if err := os.Symlink(os.DevNull, filepath.Join(dir, "link.conf")); err != nil {
				t.Fatal(err)
			}
			conf := filepath.Join(dir, "unbound.conf")
			a := NewACL(conf, t.Logf)
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLRefuse, "10.2.1.1": ACLDrop, "192.0.2.1": ACLRefuse})
			rewriteFile(t, conf, "access-control: 10.0.0.0/8 allow\ninclude: "+strings.ReplaceAll(include, "{dir}", dir)+"\n")
			settle(a)
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLForward, "192.0.2.1": ACLRefuse})
		})
	}
}

func TestACLFolderFailsTheLoad(t *testing.T) {
	const good = "access-control: 10.0.0.0/8 deny\n"
	for _, include := range []string{"{dir}/openvpn.d.conf", "{dir}/openvpn.*.conf"} {
		t.Run(strings.TrimPrefix(include, "{dir}/"), func(t *testing.T) {
			files := map[string]string{"unbound.conf": good + "include: " + include + "\n", "openvpn.d.conf/x": ""}
			a, _, _ := newACLTree(t, files)
			checkLookup(t, a, "10.1.1.1", ACLForward)

			files["unbound.conf"] = good
			a, dir, log := newACLTree(t, files)
			checkLookup(t, a, "10.1.1.1", ACLDrop)
			rewriteFile(t, filepath.Join(dir, "unbound.conf"),
				"access-control: 10.0.0.0/8 allow\ninclude: "+strings.ReplaceAll(include, "{dir}", dir)+"\n")
			settle(a)
			checkLookup(t, a, "10.1.1.1", ACLDrop)
			if got := strings.Count(log.joined(), "keeping the last good rules"); got != 1 {
				t.Errorf("want the folder logged once, got %d; log:\n%s", got, log.joined())
			}
		})
	}
}

func TestACLLinkToAPlainFileIsRead(t *testing.T) {
	for _, include := range []string{"{dir}/own.conf", "{dir}/ow*.conf"} {
		t.Run(strings.TrimPrefix(include, "{dir}/"), func(t *testing.T) {
			dir := confTree(t, map[string]string{
				"unbound.conf":     "include: " + include + "\n",
				"elsewhere/target": "access-control: 10.0.0.0/8 deny\n",
			})
			target := filepath.Join(dir, "elsewhere", "target")
			if err := os.Symlink(target, filepath.Join(dir, "own.conf")); err != nil {
				t.Fatal(err)
			}
			a := NewACL(filepath.Join(dir, "unbound.conf"), t.Logf)
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLDrop, "192.0.2.1": ACLRefuse})
			rewriteFile(t, target, "access-control: 10.0.0.0/8 allow\n")
			settle(a)
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLForward, "192.0.2.1": ACLRefuse})
		})
	}
}

// The file that takes the place of something unusable is waited for like one that was missing: its rows may not be
// written yet.
func TestACLFileInPlaceOfAFolderIsWaitedForWhileItIsWritten(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{"unbound.conf": "access-control: 10.0.0.0/8 deny\n", "inc.conf/x": ""})
	inc := filepath.Join(dir, "inc.conf")
	rewriteFile(t, filepath.Join(dir, "unbound.conf"), "access-control: 10.0.0.0/8 allow\ninclude: "+inc+"\n")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop) // before-state: the load failed
	if err := os.RemoveAll(inc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inc, []byte("# one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a.Refresh()
	rewriteFile(t, inc, "# one\n# two\n")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop) // the file still changes
	rewriteFile(t, inc, "# one\n# two\naccess-control: 10.1.0.0/16 refuse\n")
	settle(a)
	checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLRefuse, "10.2.1.1": ACLForward})
}

// The listing of a pattern's folder opens it by name, after the check that it is one.
func TestACLListingAPipeDoesNotWait(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	makePipe(t, pipe)
	withoutWaiting(t, pipe, func() {
		if names, err := readDirNames(pipe); err == nil {
			t.Errorf("readDirNames of a pipe: got %q and no error, want an error", names)
		}
	})
}

// padFile makes path size bytes long: a hole, which reads as one over-long line, then a newline and tail.
func padFile(t *testing.T, path string, size int64, tail string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("\n"+tail), size-int64(len(tail))-1); err != nil {
		t.Fatal(err)
	}
	if fi := mustStat(t, path); fi.Size() != size {
		t.Fatalf("test premise: %s is %d bytes, want %d", path, fi.Size(), size)
	}
}

func TestACLBytesOfOneLoadAreBounded(t *testing.T) {
	const tail = "access-control: 10.2.0.0/16 deny\n"
	for _, c := range []struct {
		name  string
		files int   // includes the bytes are spread over
		over  int64 // bytes above the limit
	}{
		{"one file, exactly the limit", 1, 0},
		{"one file, a byte over", 1, 1},
		{"three files, exactly the limit", 3, 0},
		{"three files, a byte over", 3, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := confTree(t, map[string]string{"unbound.conf": "access-control: 10.0.0.0/8 deny\n"})
			conf, log := filepath.Join(dir, "unbound.conf"), &capturedLog{}
			a := NewACL(conf, log.logf)
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLDrop, "10.2.1.1": ACLDrop}) // before-state

			main := "access-control: 10.0.0.0/8 allow\ninclude: " + dir + "/*.inc\n"
			rewriteFile(t, conf, main)
			left := wantACLBytes + c.over - int64(len(main))
			for i := range c.files {
				size := left / int64(c.files-i)
				padFile(t, filepath.Join(dir, string(rune('a'+i))+".inc"), size, tail)
				left -= size
			}
			settle(a)
			start := NewACL(conf, t.Logf)
			if c.over == 0 {
				want := map[string]ACLAction{"10.1.1.1": ACLForward, "10.2.1.1": ACLDrop, "192.0.2.1": ACLRefuse}
				checkAll(t, a, want)
				checkAll(t, start, want)
				return
			}
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLDrop, "10.2.1.1": ACLDrop, "192.0.2.1": ACLRefuse})
			checkAll(t, start, map[string]ACLAction{"10.1.1.1": ACLForward, "10.2.1.1": ACLForward, "192.0.2.1": ACLForward})
			if got := strings.Count(log.joined(), "more than 268435456 bytes"); got != 1 {
				t.Errorf("want the limit logged once, got %d; log:\n%s", got, log.joined())
			}

			padFile(t, filepath.Join(dir, "a.inc"), 1<<10, tail) // back under the limit
			settle(a)
			checkAll(t, a, map[string]ACLAction{"10.1.1.1": ACLForward, "10.2.1.1": ACLDrop, "192.0.2.1": ACLRefuse})
		})
	}
}

// The bytes read count, not the size the file had when it was opened.
func TestACLFileThatGrowsOverTheLimitWhileReadFailsTheLoad(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 deny"))
	w := newConfWalker(func(path string) (fs.File, error) {
		f, err := os.Open(path)
		return &writeDuringRead{f, func() {
			if err := os.Truncate(path, wantACLBytes+1); err != nil {
				t.Error(err)
			}
		}}, err
	})
	if err := w.file(path, 0); err == nil || !strings.Contains(err.Error(), "more than 268435456 bytes") {
		t.Errorf("a file that grew over the limit: got error %v, want one that names the limit", err)
	}
}

// A start whose config cannot be read asks the decider for every client, so blocking works while the ACL does not.
func TestDeciderIsAskedWhenTheFirstACLLoadFails(t *testing.T) {
	const deny = "access-control: 127.0.0.0/8 deny\ninclude: "
	for _, c := range []struct {
		name string
		make func(t *testing.T, path string)
	}{
		{"pipe", makePipe},
		{"over the limit", func(t *testing.T, path string) { padFile(t, path, wantACLBytes+1, "") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			inc := filepath.Join(t.TempDir(), "inc.conf")
			c.make(t, inc)
			conf := writeACLFile(t, deny+inc+"\n")
			withoutWaiting(t, inc, func() {
				if got := NewACL(conf, t.Logf).Lookup(mustAddr(t, clientAllowed)); got != ACLForward {
					t.Errorf("Lookup after a first load that fails: got %s, want forward", got)
				}
			})
			if t.Failed() {
				return // a denied client gets no reply to wait for
			}
			r := newRig(t, rigConfig{acl: deny + inc + "\n"})
			r.autoAnswer(func(q decidedQuery) []byte { return append(echoAnswer(q), "block"...) })
			for _, tr := range transports {
				query := buildQuery(t, 0x1111, "blocked.example.", true)
				got := r.roundTrip(tr, clientAllowed, query)
				if want := append(echoAnswer(r.nextQuery()), "block"...); !bytes.Equal(got, want) {
					t.Errorf("%s reply: got %x, want the decider's answer %x", tr.name, got, want)
				}
			}
		})
	}
}
