package main

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Issue #4229: Core and its Update worker run as their own user, never as root. Before each Core start the Outpost makes
// Core's folders and gives them to that user. The first time (Core's state folder still root's: only root has written Core's
// trees), Core's data from an earlier install is moved first, by `CORE --move-earlier` run as root, and then every tree is
// handed over without following a link, the state folder last. Every later start hands over only the top folders.

// earlierEnv names the file the fake Core's --move-earlier writes what it saw into: its euid and the state folder's owner.
const earlierEnv = "PFB_OUTPOST_TEST_EARLIER"

// fakeMoveEarlier is the fake Core's --move-earlier one-shot.
func fakeMoveEarlier(args []string) int {
	state := ""
	for i, a := range args {
		if a == "--state-dir" && i+1 < len(args) {
			state = args[i+1]
		}
	}
	info, err := os.Lstat(state)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake --move-earlier:", err)
		return 1
	}
	seen := fmt.Sprintf("euid=%d state-owner=%d", os.Geteuid(), info.Sys().(*syscall.Stat_t).Uid)
	return map[bool]int{true: 0, false: 1}[os.WriteFile(os.Getenv(earlierEnv), []byte(seen), 0o600) == nil]
}

// coreAccount is the unprivileged account the tests run Core as; they need root to hand anything to it.
func coreAccount(t *testing.T) (name string, uid, gid uint32) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("handing folders to another user needs root (the CI Go gate runs the tests as root)")
	}
	u, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("no account nobody: %v", err)
	}
	id, _ := strconv.ParseUint(u.Uid, 10, 32)
	group, _ := strconv.ParseUint(u.Gid, 10, 32)
	return u.Username, uint32(id), uint32(group)
}

// coreBox is a scratch root that stands for /: the Core program the core user can run, its state folder and its other folders.
type coreBox struct {
	root, core, state, earlier string
	folders                    []string
}

func newCoreBox(t *testing.T) *coreBox {
	t.Helper()
	root, err := os.MkdirTemp("", "outpost") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	b := &coreBox{root: root, core: filepath.Join(root, "bin", "pfb-core"), state: filepath.Join(root, "etc", "pfb_core"),
		earlier: filepath.Join(root, "earlier"),
		folders: []string{filepath.Join(root, "db", "pfblockerng", "core"), filepath.Join(root, "share", "pfb_core")}}
	// the test binary is the fake Core; the go tool's own folder is root's alone
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	put(t, b.core, string(self), 0o755)
	return b
}

// put writes content to path, root's, making its folders (0755) as root.
func put(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// startAs runs the Outpost with Core as account; it does not wait for Core.
func (b *coreBox) startAs(t *testing.T, account string) *outpost {
	t.Helper()
	t.Setenv(fakeCoreEnv, "1")
	t.Setenv(earlierEnv, b.earlier)
	restartDelay = 50 * time.Millisecond
	o := &outpost{socket: filepath.Join(b.root, "run", "api.sock"), pidfile: filepath.Join(b.root, "core.pid"), code: make(chan int, 1), stderr: &syncBuffer{}}
	var ctx context.Context
	ctx, o.cancel = context.WithCancel(context.Background())
	args := []string{"--socket", o.socket, "--core", b.core, "--core-pidfile", o.pidfile, "--core-user", account, "--core-state", b.state}
	for _, f := range b.folders {
		args = append(args, "--core-folder", f)
	}
	args = append(args, "--", "--state-dir", b.state)
	go func() { o.code <- run(ctx, args, o.stderr) }()
	t.Cleanup(func() {
		o.cancel()
		select {
		case <-o.code:
		case <-time.After(watchdog):
			t.Error("STUCK: the Outpost did not stop")
		}
	})
	return o
}

func (o *outpost) waitCore(t *testing.T) {
	t.Helper()
	waitFor(t, func() bool { _, err := os.Stat(o.pidfile); return err == nil })
}

// waitRefused waits until the Outpost logs that it did not start Core, for want.
func (o *outpost) waitRefused(t *testing.T, want string) {
	t.Helper()
	waitFor(t, func() bool { return strings.Contains(o.stderr.String(), "Core not started") })
	if log := o.stderr.String(); !strings.Contains(log, want) {
		t.Fatalf("the Outpost's log %q does not say %q", log, want)
	}
	if _, err := os.Stat(o.pidfile); err == nil {
		t.Fatal("Core started")
	}
}

func owner(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Uid
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestCoreRunsAsItsUserWithItsGroupAlone(t *testing.T) {
	account, uid, gid := coreAccount(t)
	o := newCoreBox(t).startAs(t, account)
	o.waitCore(t)
	if _, got := o.post(t, "Creds"); got != fmt.Sprintf("uid=%d euid=%d gid=%d egid=%d groups=[%d]\n", uid, uid, gid, gid, gid) {
		t.Errorf("Core runs with %q, want uid and gid %d/%d and no other group", got, uid, gid)
	}
}

// Scenario: the first start after the upgrade from 4.0. Given Core's state folder and trees as 4.0 left them, root's alone,
// with a link out of a tree to a file and a folder of root's
func TestTheFirstStartMovesEarlierDataAsRootThenHandsEveryTreeOverWithoutFollowingLinks(t *testing.T) {
	account, uid, gid := coreAccount(t)
	b := newCoreBox(t)
	put(t, filepath.Join(b.state, "core.lock"), "", 0o600)
	put(t, filepath.Join(b.folders[0], "deny", "pfB_PRI1_v4.txt"), "1.2.3.4\n", 0o600)
	put(t, filepath.Join(b.folders[1], "geoip", "cc", "US_v4.txt"), "1.0.0.0/8\n", 0o644)
	outside := filepath.Join(b.root, "secret")
	put(t, filepath.Join(outside, "shadow"), "root's", 0o600)
	for _, l := range []string{filepath.Join(b.folders[0], "to-file"), filepath.Join(b.folders[1], "to-folder")} {
		target := outside
		if strings.HasSuffix(l, "to-file") {
			target = filepath.Join(outside, "shadow")
		}
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
	}
	// When the Outpost starts Core
	o := b.startAs(t, account)
	o.waitCore(t)
	// Then Core's earlier data was moved by root, before anything was handed over
	if got, _ := os.ReadFile(b.earlier); string(got) != "euid=0 state-owner=0" {
		t.Errorf("--move-earlier saw %q, want it run as root before the state folder was handed over", got)
	}
	// And every entry of Core's trees is the core user's, each link as a link
	for _, tree := range append([]string{b.state}, b.folders...) {
		err := filepath.WalkDir(tree, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, _ := os.Lstat(p)
			if st := info.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != gid {
				t.Errorf("%s is %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// And nothing a link names, nor a folder above Core's, changed hands
	for _, p := range []string{outside, filepath.Join(outside, "shadow"), filepath.Dir(b.folders[0]), filepath.Dir(b.state)} {
		if got := owner(t, p); got != 0 {
			t.Errorf("%s is now owned by %d, want root's", p, got)
		}
	}
}

// Scenario: a start after the hand-over. Given the state folder is the core user's, and a top folder root's again with a file
// of root's in it
func TestALaterStartHandsOverOnlyTheTopFoldersAndMovesNothing(t *testing.T) {
	account, uid, gid := coreAccount(t)
	b := newCoreBox(t)
	put(t, filepath.Join(b.state, "core.lock"), "", 0o600)
	if err := os.Lchown(b.state, int(uid), int(gid)); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(b.folders[0], "deny", "root.txt")
	put(t, inner, "root's", 0o600)
	// When the Outpost starts Core
	o := b.startAs(t, account)
	o.waitCore(t)
	// Then the top folder is the core user's, and what is in it stays as it was
	if got := owner(t, b.folders[0]); got != uid {
		t.Errorf("%s is owned by %d, want %d", b.folders[0], got, uid)
	}
	for _, p := range []string{inner, filepath.Dir(inner), filepath.Join(b.state, "core.lock")} {
		if got := owner(t, p); got != 0 {
			t.Errorf("%s is owned by %d after a later start, want it left root's", p, got)
		}
	}
	// And no earlier data was moved
	if _, err := os.Stat(b.earlier); !os.IsNotExist(err) {
		t.Errorf("--move-earlier ran after the hand-over (Stat: %v)", err)
	}
}

func TestMissingFoldersAreMadeForCoreUnderFoldersOfRoots(t *testing.T) {
	account, uid, _ := coreAccount(t)
	b := newCoreBox(t) // no state folder, no folder of Core's, nor their parents: a RAM disk's /var at boot
	o := b.startAs(t, account)
	o.waitCore(t)
	for path, want := range map[string]fs.FileMode{b.state: 0o700, b.folders[0]: 0o755, b.folders[1]: 0o755} {
		if got := owner(t, path); got != uid {
			t.Errorf("%s is owned by %d, want %d", path, got, uid)
		}
		if got := mode(t, path); got != want {
			t.Errorf("%s has mode %v, want %v", path, got, want)
		}
	}
	parent := filepath.Dir(b.folders[0])
	if got, m := owner(t, parent), mode(t, parent); got != 0 || m != 0o755 {
		t.Errorf("%s is %d, mode %v; want root's, 0755", parent, got, m)
	}
}

func TestCoreIsNotStartedWithoutItsAccount(t *testing.T) {
	coreAccount(t)
	o := newCoreBox(t).startAs(t, "_pfb_no_such_user")
	o.waitRefused(t, "_pfb_no_such_user")
}

func TestCoreIsNotStartedAsRoot(t *testing.T) {
	coreAccount(t)
	o := newCoreBox(t).startAs(t, "root")
	o.waitRefused(t, "root")
}

// A folder of Core's that is a link, or that a third user owns, is refused: the Outpost hands nothing over and starts no Core.
func TestCoreIsNotStartedOverAFolderItCannotOwn(t *testing.T) {
	account, _, _ := coreAccount(t)
	for name, plant := range map[string]func(b *coreBox) error{
		"a link": func(b *coreBox) error {
			put(t, filepath.Join(b.root, "elsewhere", "x"), "root's", 0o600)
			if err := os.MkdirAll(filepath.Dir(b.folders[1]), 0o755); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(b.root, "elsewhere"), b.folders[1])
		},
		"another account's": func(b *coreBox) error {
			if err := os.MkdirAll(b.folders[1], 0o755); err != nil {
				return err
			}
			other := otherAccount(t)
			return os.Lchown(b.folders[1], int(other), int(other))
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newCoreBox(t)
			put(t, filepath.Join(b.state, "core.lock"), "", 0o600)
			if err := plant(b); err != nil {
				t.Fatal(err)
			}
			o := b.startAs(t, account)
			o.waitRefused(t, b.folders[1])
			if got := owner(t, b.state); got != 0 {
				t.Errorf("the state folder was handed over (owner %d) though Core did not start", got)
			}
		})
	}
}

// otherAccount is the uid of an account that exists and is neither root nor the core user's.
func otherAccount(t *testing.T) uint32 {
	t.Helper()
	u, err := user.Lookup("daemon")
	if err != nil {
		t.Skipf("no account daemon: %v", err)
	}
	id, _ := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(id)
}

// Scenario: Core's account was lost and made again with other ids. Given Core's trees owned by a uid no account has, when the
// Outpost starts Core, every tree is handed to the account it is now
func TestTheTreesOfALostAccountAreHandedToTheAccountMadeAgain(t *testing.T) {
	account, uid, gid := coreAccount(t)
	const lost = 4229753
	if _, err := user.LookupId(strconv.Itoa(lost)); err == nil {
		t.Skipf("uid %d has an account here", lost)
	}
	b := newCoreBox(t)
	put(t, filepath.Join(b.state, "core.lock"), "", 0o600)
	put(t, filepath.Join(b.folders[0], "deny", "pfB_PRI1_v4.txt"), "1.2.3.4\n", 0o600)
	put(t, filepath.Join(b.folders[1], "geoip", "cc", "US_v4.txt"), "1.0.0.0/8\n", 0o644)
	trees := append([]string{b.state}, b.folders...)
	for _, tree := range trees {
		if err := filepath.WalkDir(tree, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Lchown(p, lost, lost)
		}); err != nil {
			t.Fatal(err)
		}
	}
	o := b.startAs(t, account)
	o.waitCore(t)
	for _, tree := range trees {
		if err := filepath.WalkDir(tree, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, _ := os.Lstat(p)
			if st := info.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != gid {
				t.Errorf("%s is %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheCoreUserNeedsTheStateFolder(t *testing.T) {
	var stderr bytes.Buffer
	dir := t.TempDir() // a regression that reaches the socket stays in the test's folder
	args := []string{"--socket", filepath.Join(dir, "s"), "--core", filepath.Join(dir, "c"), "--core-pidfile", filepath.Join(dir, "p"),
		"--core-user", "_pfblockerng", "--"}
	if code := run(context.Background(), args, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage") {
		t.Errorf("run(%q) = %d %q, want 2 and the usage", args, code, stderr.String())
	}
}

// tooDeep is the first folder of a chain inside dir whose path is longer than the system takes (PATH_MAX, 4096 on Linux and
// 1024 on FreeBSD): chowning past it fails, as a hand-over the Outpost is killed in, or whose chown fails, stops there. The
// name sorts before core.lock, so a walk reaches it first.
func tooDeep(t *testing.T, dir string) string {
	t.Helper()
	t.Chdir(dir)
	name := strings.Repeat("a", 200)
	for range 25 {
		if err := os.Mkdir(name, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(name); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, name)
}

func TestAnInterruptedFirstHandOverIsRedoneInFullAtTheNextStart(t *testing.T) {
	name, uid, _ := coreAccount(t)
	b := newCoreBox(t)
	lock := filepath.Join(b.state, "core.lock")
	put(t, lock, "", 0o600)
	// Given the box as 4.0 left it, and a hand-over that stops part way through Core's state folder
	deep := tooDeep(t, b.state)
	u := &coreUser{name: name, state: b.state, folders: b.folders}
	if _, err := u.prepare(func() error { return nil }); err == nil {
		t.Fatal("the hand-over went past a path the system refuses")
	}
	// it stopped part way: Core's other folders, walked before the state folder, are its user's, the state folder not yet
	if got := owner(t, b.folders[0]); got != uid {
		t.Fatalf("the hand-over stopped before it began: Core's folder is uid %d's", got)
	}
	if got := owner(t, b.state); got != 0 {
		t.Fatalf("an unfinished hand-over marked the state folder handed over (uid %d's)", got)
	}
	// When what stopped it is gone and Core is started again
	if err := os.RemoveAll(deep); err != nil {
		t.Fatal(err)
	}
	if _, err := u.prepare(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Then Core's lock is its user's: the state folder was not marked handed over before its contents were
	if got := owner(t, lock); got != uid {
		t.Fatalf("Core's lock is uid %d's after the redone hand-over, not Core user's %d", got, uid)
	}
}

func TestTheFirstHandOverLeavesAFileLinkedFromElsewhereToItsOwner(t *testing.T) {
	name, uid, _ := coreAccount(t)
	b := newCoreBox(t)
	// Given a file of root's outside Core's folders, and a hard link to it in one of them
	outside := filepath.Join(b.root, "master.passwd")
	put(t, outside, "root", 0o600)
	put(t, filepath.Join(b.folders[0], "list.txt"), "x", 0o644)
	if err := os.Link(outside, filepath.Join(b.folders[0], "linked")); err != nil {
		t.Fatal(err)
	}
	// When Core's folders are handed over the first time
	u := &coreUser{name: name, state: b.state, folders: b.folders}
	if _, err := u.prepare(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Then the file outside stays root's, and the rest is Core user's
	if got := owner(t, outside); got != 0 {
		t.Fatalf("a file of root's outside Core's folders is uid %d's through a hard link", got)
	}
	if got := owner(t, filepath.Join(b.folders[0], "list.txt")); got != uid {
		t.Fatalf("a list in Core's folder is uid %d's, not Core user's %d", got, uid)
	}
}

func TestTheFirstHandOverGivesCoreAFileWhoseEveryNameIsInItsFolders(t *testing.T) {
	name, uid, _ := coreAccount(t)
	b := newCoreBox(t)
	// Given a list 4.0's Core linked under two names in Core's folders (as its blacklist extraction does), one in each tree
	list := filepath.Join(b.folders[0], "ut1", "ads", "domains")
	put(t, list, "ads.example", 0o644)
	other := filepath.Join(b.folders[1], "domains")
	if err := os.MkdirAll(b.folders[1], 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(list, other); err != nil {
		t.Fatal(err)
	}
	// When Core's folders are handed over the first time
	u := &coreUser{name: name, state: b.state, folders: b.folders}
	if _, err := u.prepare(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Then it is Core user's: no name of it is outside Core's folders
	if got := owner(t, list); got != uid {
		t.Fatalf("a list whose every name is in Core's folders is uid %d's, not Core user's %d", got, uid)
	}
}

func TestTheFirstHandOverLeavesAFileWithTwoNamesInsideAndOneOutsideToItsOwner(t *testing.T) {
	name, _, _ := coreAccount(t)
	b := newCoreBox(t)
	// Given a file of root's outside Core's folders with two more names in them: all its names are not Core's
	outside := filepath.Join(b.root, "master.passwd")
	put(t, outside, "root", 0o600)
	if err := os.MkdirAll(b.folders[1], 0o755); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{filepath.Join(b.folders[1], "one"), filepath.Join(b.folders[1], "two")} {
		if err := os.Link(outside, in); err != nil {
			t.Fatal(err)
		}
	}
	// When Core's folders are handed over the first time
	u := &coreUser{name: name, state: b.state, folders: b.folders}
	if _, err := u.prepare(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Then it stays root's: a name of it is outside Core's folders
	if got := owner(t, outside); got != 0 {
		t.Fatalf("a file of root's with a name outside Core's folders is uid %d's", got)
	}
}
