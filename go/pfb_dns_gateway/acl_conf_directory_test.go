package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Unbound changes into its `directory:` as soon as it reads that line and opens every later relative `include:` from
// there; pfSense writes `directory: "/var/unbound"` near the top of unbound.conf. The gateway's own working directory
// (this package's, in the tests) holds none of these files.

func TestACLRelativeIncludeIsReadFromUnboundsDirectory(t *testing.T) {
	a, _, log := newACLTree(t, map[string]string{
		"unbound.conf": "server:\n    directory: \"{dir}/etc\"\n    access-control: 10.0.0.0/8 allow\n" +
			"    include: acl.d/*.conf\n    include: \"plain.conf\"\n",
		"etc/acl.d/deny.conf": aclText("10.1.0.0/16 deny"),
		"etc/plain.conf":      aclText("10.2.0.0/16 refuse"),
	})
	checkAll(t, a, map[string]ACLAction{"10.1.2.3": ACLDrop, "10.2.2.3": ACLRefuse, "10.9.9.9": ACLForward})
	if !strings.Contains(log.joined(), "loaded 3 entries from 3 files") {
		t.Errorf("want both relative includes read; log:\n%s", log.joined())
	}
}

// A relative `directory:` is taken from the one Unbound is in; the last `directory:` read so far counts, in whichever
// file it is, since Unbound's chdir outlasts the include that made it.
func TestACLRelativeDirectoryMovesFromTheCurrentOne(t *testing.T) {
	a, _, _ := newACLTree(t, map[string]string{
		"unbound.conf": "directory: {dir}\ninclude: {dir}/dir.conf\ninclude: acl.conf\n",
		"dir.conf":     "directory: sub\n",
		"sub/acl.conf": aclText("10.1.0.0/16 deny"),
		"acl.conf":     aclText("10.1.0.0/16 refuse"),
	})
	checkLookup(t, a, "10.1.2.3", ACLDrop)
}

// Unbound only logs a chdir that fails and stays where it was; an empty `directory:` does not move it either.
func TestACLDirectoryThatIsNoDirectoryLeavesUnboundWhereItWas(t *testing.T) {
	for _, line := range []string{`directory: "{dir}/missing"`, `directory: {dir}/file.conf`, `directory: ""`} {
		t.Run(line, func(t *testing.T) {
			a, _, _ := newACLTree(t, map[string]string{
				"unbound.conf": "directory: {dir}\n" + line + "\ninclude: acl.conf\n",
				"file.conf":    "",
				"acl.conf":     aclText("10.1.0.0/16 deny"),
			})
			checkLookup(t, a, "10.1.2.3", ACLDrop)
		})
	}
}

// An include read before any `directory:` is opened as written, as Unbound opens it from where it started.
func TestACLRelativeIncludeBeforeDirectoryIsOpenedAsWritten(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, writeACLFile(t, aclText("10.1.0.0/16 deny")))
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := newACLTree(t, map[string]string{
		"unbound.conf": "include: " + rel + "\ndirectory: {dir}\n",
	})
	checkLookup(t, a, "10.1.2.3", ACLDrop)
}

// A `directory:` that names no directory yet moves Unbound once it does: the next reload reads from it.
func TestACLRefreshWatchesWhetherTheDirectoryIsThere(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf": "directory: {dir}\ndirectory: later\ninclude: acl.d/*.conf\n",
		"acl.d/a.conf": aclText("10.1.0.0/16 allow"),
	})
	checkLookup(t, a, "10.1.2.3", ACLForward)
	if err := os.MkdirAll(filepath.Join(dir, "later", "acl.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "later", "acl.d", "a.conf"), []byte(aclText("10.1.0.0/16 deny")), 0o644); err != nil {
		t.Fatal(err)
	}
	if !settle(a) {
		t.Fatal("Refresh() after the directory appeared: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.2.3", ACLDrop)
}

// A directory whose name holds a pattern character is a name: only the include's own pattern is matched.
func TestACLDirectoryNameWithAPatternCharacterIsTakenLiterally(t *testing.T) {
	a, _, _ := newACLTree(t, map[string]string{
		"unbound.conf":     "directory: \"{dir}/a*b\"\ninclude: acl.d/*.conf\n",
		"a*b/acl.d/x.conf": aclText("10.1.0.0/16 deny"),
		"axb/acl.d/x.conf": aclText("10.2.0.0/16 deny"),
	})
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	checkLookup(t, a, "10.2.2.3", ACLRefuse)
}

// A `..` after a symlink goes where the kernel takes it, for a glob as for a plain path: Unbound opens the files from
// the directory it changed into.
func TestACLDotDotAfterASymlinkIsResolvedByTheKernel(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf":   "directory: \"{dir}/link/..\"\ninclude: *.acl\ninclude: plain.acl\n",
		"real/inner/x":   "",
		"real/a.acl":     aclText("10.1.0.0/16 deny"),
		"real/plain.acl": aclText("10.2.0.0/16 deny"),
		"a.acl":          aclText("10.1.0.0/16 refuse"),
		"plain.acl":      aclText("10.2.0.0/16 refuse"),
	})
	if err := os.Symlink(filepath.Join(dir, "real", "inner"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if !settle(a) {
		t.Fatal("Refresh() after the symlink appeared: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	checkLookup(t, a, "10.2.2.3", ACLDrop)
}

// Unbound's start reads its config as root, which may change into any directory, so the walk enters a `directory:`
// whatever its mode. A user that may not search it then fails to read the include; it never falls back to the rows of
// the directory it stood in before.
func TestACLDirectoryIsEnteredWhateverItsMode(t *testing.T) {
	_, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf":    "directory: {dir}\ndirectory: closed\ninclude: acl.conf\n",
		"acl.conf":        aclText("10.1.0.0/16 deny"),
		"closed/acl.conf": aclText("10.1.0.0/16 refuse"),
	})
	closed := filepath.Join(dir, "closed")
	if err := os.Chmod(closed, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o755) })
	log := &capturedLog{}
	b := NewACL(filepath.Join(dir, "unbound.conf"), log.logf)
	if os.Geteuid() == 0 {
		checkLookup(t, b, "10.1.2.3", ACLRefuse)
		return
	}
	checkLookup(t, b, "10.1.2.3", ACLForward)
	if !strings.Contains(log.joined(), "forwarding every query") {
		t.Errorf("want the load to fail on the include it may not read; log:\n%s", log.joined())
	}
}

// The gateway reads its first config as root and then becomes Unbound's user before it refreshes. A directory only
// root may search is still where Unbound's start stands, so the change of user does not move the walk back to the rows
// of the directory before it: the include it can no longer read is a failed reload, and the rules read as root stay.
func TestACLDirectoryEnteredAsRootStaysWhenTheUserChanges(t *testing.T) {
	checkDirectoryStaysWhenTheUserChanges(t, "TestACLDirectoryEnteredAsRootStaysWhenTheUserChanges", "closed", "closed")
}

// The same for a directory under one only root may search: Unbound's user may not even see whether it is there.
func TestACLDirectoryUnderOneOnlyRootMaySearchStaysWhenTheUserChanges(t *testing.T) {
	checkDirectoryStaysWhenTheUserChanges(t, "TestACLDirectoryUnderOneOnlyRootMaySearchStaysWhenTheUserChanges",
		"hidden/sub", "hidden")
}

// checkDirectoryStaysWhenTheUserChanges loads, as root, a config that changes into inner, with locked (inner or a
// directory above it) mode 0700, then becomes another user, refreshes, and wants the row read from inner still served.
func checkDirectoryStaysWhenTheUserChanges(t *testing.T, testName, inner, locked string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root: what it checks is the gateway's change from root to another user")
	}
	dir := os.Getenv("PFB_ACL_DIR_TREE") // the child gets the tree root made, so root also removes it
	if dir == "" {
		dir = confTree(t, map[string]string{
			"unbound.conf":      "directory: {dir}\ndirectory: " + inner + "\ninclude: acl.conf\n",
			"acl.conf":          aclText("10.1.0.0/16 deny"),
			inner + "/acl.conf": aclText("10.1.0.0/16 refuse"),
		})
		for _, d := range []string{filepath.Dir(dir), dir} { // the user may reach the tree, not search locked
			if err := os.Chmod(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(filepath.Join(dir, locked), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PFB_ACL_DIR_TREE", dir)
		runAsModeUser(t, testName)
		return
	}
	a := NewACL(filepath.Join(dir, "unbound.conf"), t.Logf)
	checkLookup(t, a, "10.1.2.3", ACLRefuse)
	becomeModeUser(t)
	settle(a)
	checkLookup(t, a, "10.1.2.3", ACLRefuse)
}

// A directory the first load found absent stays absent when a later refresh cannot stat it. That
// refresh changes nothing and logs nothing, and an edit of the tree's include is served.
func TestACLAbsentDirectoryUnderOneOnlyRootMaySearchIsNotEnteredWhenTheUserChanges(t *testing.T) {
	checkLockedDirectoryWhenTheUserChanges(t,
		"TestACLAbsentDirectoryUnderOneOnlyRootMaySearchIsNotEnteredWhenTheUserChanges", lockedDirCase{})
}

// The same when that path is a plain file. A stat that fails for lack of permission leaves the tree's
// include in force, and an edit of it is served.
func TestACLPlainFileUnderOneOnlyRootMaySearchIsNotEnteredWhenTheUserChanges(t *testing.T) {
	checkLockedDirectoryWhenTheUserChanges(t,
		"TestACLPlainFileUnderOneOnlyRootMaySearchIsNotEnteredWhenTheUserChanges", lockedDirCase{plainFile: true})
}

// The answer for the absent directory stands when a load fails before reading its line and a later
// load reads the line again. Once the earlier include is back, an edit of the tree's file is served.
func TestACLAbsentDirectoryAnswerStandsAfterALoadFailsBeforeTheDirectory(t *testing.T) {
	checkLockedDirectoryWhenTheUserChanges(t,
		"TestACLAbsentDirectoryAnswerStandsAfterALoadFailsBeforeTheDirectory", lockedDirCase{earlyInclude: true})
}

// When a later refresh can stat the path and it is a directory, the walk enters it and serves the
// include that stands there.
func TestACLDirectoryUnderOneOnlyRootMaySearchIsEnteredOnceTheUserCanStatIt(t *testing.T) {
	checkLockedDirectoryWhenTheUserChanges(t,
		"TestACLDirectoryUnderOneOnlyRootMaySearchIsEnteredOnceTheUserCanStatIt", lockedDirCase{enterLater: true})
}

type lockedDirCase struct {
	plainFile    bool // hidden/missing is a file; otherwise it is absent
	earlyInclude bool // an absolute include stands before the directory lines
	enterLater   bool // the other user can then search hidden, and the directory exists
}

// checkLockedDirectoryWhenTheUserChanges loads as root, with hidden mode 0700, then becomes another
// user. plainFile makes hidden/missing a file; earlyInclude fails a load before that directory line;
// enterLater lets that user search hidden and creates the directory for the walk to enter.
func checkLockedDirectoryWhenTheUserChanges(t *testing.T, testName string, c lockedDirCase) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root: what it checks is the gateway's change from root to another user")
	}
	dir := os.Getenv("PFB_ACL_DIR_TREE") // the child gets the tree root made, so root also removes it
	if dir == "" {
		conf := "directory: {dir}\ndirectory: hidden/missing\ninclude: acl.conf\n"
		if c.earlyInclude {
			conf = "include: {dir}/early.conf\n" + conf
		}
		files := map[string]string{
			"unbound.conf": conf,
			"acl.conf":     aclText("10.1.0.0/16 deny"),
		}
		if c.plainFile {
			files["hidden/missing"] = "not a directory\n"
		}
		if c.earlyInclude {
			files["early.conf"] = "#\n"
		}
		dir = confTree(t, files)
		hidden := filepath.Join(dir, "hidden")
		if !c.plainFile {
			if err := os.MkdirAll(hidden, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, d := range []string{filepath.Dir(dir), dir} { // the user may reach the tree, not search hidden
			if err := os.Chmod(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(hidden, 0o700); err != nil {
			t.Fatal(err)
		}
		modeUser, err := lookupAccount("nobody")
		if err != nil {
			t.Fatal(err)
		}
		// Owned by the user the child becomes, so that user can change it after the drop.
		if !c.enterLater {
			if err := os.Chown(filepath.Join(dir, "acl.conf"), modeUser.uid, modeUser.gid); err != nil {
				t.Fatal(err)
			}
		}
		if c.earlyInclude {
			if err := os.Chown(dir, modeUser.uid, modeUser.gid); err != nil {
				t.Fatal(err)
			}
		}
		if c.enterLater {
			// No search bit: the owner cannot stat inside until it chmods, while root still can.
			if err := os.Chown(hidden, modeUser.uid, modeUser.gid); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(hidden, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PFB_ACL_DIR_TREE", dir)
		runAsModeUser(t, testName)
		return
	}

	target := filepath.Join(dir, "hidden", "missing")
	info, err := os.Stat(target)
	if c.plainFile {
		if err != nil || info.IsDir() {
			t.Fatalf("test premise: hidden/missing must be a file, info %v, err %v", info, err)
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("test premise: hidden/missing must be absent, info %v, err %v", info, err)
	}
	log := &capturedLog{}
	a := NewACL(filepath.Join(dir, "unbound.conf"), log.logf)
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	becomeModeUser(t)
	if _, err := os.Stat(target); !os.IsPermission(err) {
		t.Fatalf("test premise: the other user must not stat hidden/missing, err %v", err)
	}
	switch {
	case c.enterLater:
		enterTheLockedDirectory(t, a, dir)
	case c.earlyInclude:
		serveTheEditAfterTheEarlierIncludeReturns(t, a, log, dir)
	default:
		serveTheEditWhenTheLockedPathStaysOut(t, a, log, dir)
	}
}

func serveTheEditWhenTheLockedPathStaysOut(t *testing.T, a *ACL, log *capturedLog, dir string) {
	t.Helper()
	before := log.joined()
	if a.Refresh() {
		t.Errorf("Refresh() after the change of user: got changed=true, want false; log:\n%s", log.joined())
	}
	if after := log.joined(); after != before {
		t.Errorf("Refresh() after the change of user must not log\nbefore:\n%s\nafter:\n%s", before, after)
	}
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.1.0.0/16 refuse"))
	if !settle(a) {
		t.Errorf("Refresh() after acl.conf was edited: got changed=false, want true; log:\n%s", log.joined())
	}
	checkLookup(t, a, "10.1.2.3", ACLRefuse)
}

func serveTheEditAfterTheEarlierIncludeReturns(t *testing.T, a *ACL, log *capturedLog, dir string) {
	t.Helper()
	early := filepath.Join(dir, "early.conf")
	if err := os.Remove(early); err != nil {
		t.Fatal(err)
	}
	if !a.Refresh() {
		t.Errorf("Refresh() after the earlier include was removed: got changed=false, want true; log:\n%s", log.joined())
	}
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	if !strings.Contains(log.joined(), "early.conf") {
		t.Errorf("the failed load should be the removed include; log:\n%s", log.joined())
	}
	if got := strings.Count(log.joined(), "keeping the last good rules"); got != 1 {
		t.Errorf("removing the earlier include should fail the load once, got %d; log:\n%s", got, log.joined())
	}
	if err := os.WriteFile(early, []byte("#\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !settle(a) {
		t.Errorf("Refresh() after the earlier include was put back: got changed=false, want true; log:\n%s", log.joined())
	}
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	if got := strings.Count(log.joined(), "keeping the last good rules"); got != 1 {
		t.Errorf("putting the earlier include back should load, not fail again, got %d; log:\n%s", got, log.joined())
	}
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.1.0.0/16 refuse"))
	if !settle(a) {
		t.Errorf("Refresh() after acl.conf was edited: got changed=false, want true; log:\n%s", log.joined())
	}
	checkLookup(t, a, "10.1.2.3", ACLRefuse)
}

// The tree's acl.conf still says deny, so a refuse here was read from hidden/missing.
func enterTheLockedDirectory(t *testing.T, a *ACL, dir string) {
	t.Helper()
	hidden := filepath.Join(dir, "hidden")
	if err := os.Chmod(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(hidden, "missing")
	if err := os.Mkdir(missing, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(missing, 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(missing)
	if err != nil || !info.IsDir() {
		t.Fatalf("test premise: hidden/missing must be a directory the user can stat, info %v, err %v", info, err)
	}
	if err := os.WriteFile(filepath.Join(missing, "acl.conf"), []byte(aclText("10.1.0.0/16 refuse")), 0o644); err != nil {
		t.Fatal(err)
	}
	if !settle(a) {
		t.Error("Refresh() once hidden/missing is a directory the user can stat: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.2.3", ACLRefuse)
}

// A `directory:` line first read after the change of user has no earlier answer: when its lookup fails for lack of
// permission it is entered, as Unbound's start would. The include after it cannot be read, so the last good rules stay;
// the rows of the directory before it are not read in its place.
func TestACLDirectoryFirstReadAfterTheUserChangesIsEntered(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root: what it checks is the gateway's change from root to another user")
	}
	dir := os.Getenv("PFB_ACL_DIR_TREE") // the child gets the tree root made, so root also removes it
	if dir == "" {
		dir = confTree(t, map[string]string{
			"unbound.conf":        "directory: {dir}\ninclude: acl.conf\n",
			"acl.conf":            aclText("10.1.0.0/16 deny"),
			"hidden/sub/acl.conf": aclText("10.1.0.0/16 allow"),
		})
		user, err := lookupAccount("nobody")
		if err != nil {
			t.Fatal(err)
		}
		for path, mode := range map[string]os.FileMode{filepath.Dir(dir): 0o755, dir: 0o755, filepath.Join(dir, "hidden"): 0o700} {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"unbound.conf", "acl.conf"} { // the child edits both after the change of user
			if err := os.Chown(filepath.Join(dir, name), user.uid, user.gid); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PFB_ACL_DIR_TREE", dir)
		runAsModeUser(t, "TestACLDirectoryFirstReadAfterTheUserChangesIsEntered")
		return
	}
	log := &capturedLog{}
	a := NewACL(filepath.Join(dir, "unbound.conf"), log.logf)
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	becomeModeUser(t)
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.1.0.0/16 refuse"))
	rewriteFile(t, filepath.Join(dir, "unbound.conf"), "directory: "+dir+"\ndirectory: hidden/sub\ninclude: acl.conf\n")
	settle(a)
	checkLookup(t, a, "10.1.2.3", ACLDrop)
	if got := strings.Count(log.joined(), "keeping the last good rules"); got != 1 {
		t.Errorf("want one failed load, for the include under hidden/sub, got %d; log:\n%s", got, log.joined())
	}
}

// The value of `directory:` may be single-quoted, as any Unbound string.
func TestACLSingleQuotedDirectoryMoves(t *testing.T) {
	a, _, _ := newACLTree(t, map[string]string{
		"unbound.conf": "directory: '{dir}/etc'\ninclude: acl.conf\n",
		"etc/acl.conf": aclText("10.1.0.0/16 deny"),
	})
	checkLookup(t, a, "10.1.2.3", ACLDrop)
}

// Unbound's lexer keeps a backslash and the character after it in a word: an escaped space does not end an unquoted
// value, and an escaped quote does not end a quoted one.
func TestACLDirectoryKeepsBackslashEscapesAsUnboundReadsThem(t *testing.T) {
	for _, line := range []string{`directory: {dir}/a\ b`, `directory: "{dir}/c\"d"`} {
		t.Run(line, func(t *testing.T) {
			a, _, _ := newACLTree(t, map[string]string{
				"unbound.conf":  "directory: {dir}\n" + line + "\ninclude: acl.conf\n",
				`a\ b/acl.conf`: aclText("10.1.0.0/16 deny"),
				`c\"d/acl.conf`: aclText("10.1.0.0/16 deny"),
				"acl.conf":      aclText("10.1.0.0/16 refuse"),
			})
			checkLookup(t, a, "10.1.2.3", ACLDrop)
		})
	}
}

// Unbound's include takes double quotes only and refuses a single-quoted path, so the gateway does not load it either.
func TestACLSingleQuotedIncludeFailsTheLoad(t *testing.T) {
	a, _, log := newACLTree(t, map[string]string{
		"unbound.conf": "directory: {dir}\ninclude: 'acl.conf'\n",
		"acl.conf":     aclText("10.1.0.0/16 deny"),
		"'acl.conf'":   aclText("10.1.0.0/16 refuse"),
	})
	checkLookup(t, a, "10.1.2.3", ACLForward)
	if !strings.Contains(log.joined(), "forwarding every query") {
		t.Errorf("want the load to fail; log:\n%s", log.joined())
	}
}

// A directory whose name holds a pattern character, or a backslash Unbound keeps, is that directory.
// include: ../p*.conf and include: sub/../*.conf from there are both read.
func TestACLDirectoryWithAPatternCharacterReadsDotDotGlobs(t *testing.T) {
	for _, dirName := range []string{"a*b", "a[1]", "a?b", `a\*b`} {
		t.Run(dirName, func(t *testing.T) {
			a, _, log := newACLTree(t, map[string]string{
				"unbound.conf":         "directory: \"{dir}/" + dirName + "\"\ninclude: ../p*.conf\ninclude: sub/../*.conf\n",
				"p1.conf":              "access-control: 10.1.2.3/32 deny\n",
				dirName + "/m.conf":    "access-control: 10.4.4.4/32 deny\n",
				dirName + "/sub/.keep": "",
			})
			checkAll(t, a, map[string]ACLAction{
				"10.1.2.3":  ACLDrop,
				"10.4.4.4":  ACLDrop,
				"192.0.2.1": ACLRefuse,
			})
			if strings.Contains(log.joined(), "forwarding every query") || strings.Contains(log.joined(), "keeping the last good rules") {
				t.Errorf("both includes must load; log:\n%s", log.joined())
			}
		})
	}
}

// A directory: with no value on its line fails the load, as an include: with no path does. The word on the
// next line is not the value here. The log names directory. An empty pair of quotes is a value, and it moves nothing.
func TestACLDirectoryWithoutAValueOnItsLineFailsTheLoad(t *testing.T) {
	cases := []struct{ name, line string }{
		{"nothing after the colon", "directory:\n"},
		{"only blanks", "directory:   \n"},
		{"a comment", "directory: # note\n"},
		{"only a carriage return", "directory:\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Run("first load", func(t *testing.T) {
				a, _, log := newACLTree(t, map[string]string{
					"unbound.conf": "access-control: 10.8.8.8/32 allow\n" + c.line + "{dir}/etc\ninclude: {dir}/etc/acl.conf\n",
					"etc/acl.conf": "access-control: 10.1.2.3/32 deny\n",
				})
				checkAll(t, a, map[string]ACLAction{"10.1.2.3": ACLForward, "10.8.8.8": ACLForward, "192.0.2.1": ACLForward})
				if !strings.Contains(log.joined(), "directory") || !strings.Contains(log.joined(), "forwarding every query") {
					t.Errorf("want one failed load naming directory; log:\n%s", log.joined())
				}
			})
			t.Run("keeps the last good rules", func(t *testing.T) {
				a, dir, log := newACLTree(t, map[string]string{
					"unbound.conf":   "directory: \"{dir}/etc\"\ninclude: {dir}/etc/acl.conf\n",
					"etc/acl.conf":   "access-control: 10.1.2.3/32 deny\n",
					"other/acl.conf": "access-control: 10.1.2.3/32 refuse\n",
				})
				checkLookup(t, a, "10.1.2.3", ACLDrop)
				rewriteFile(t, filepath.Join(dir, "unbound.conf"),
					c.line+dir+"/other\ninclude: "+filepath.Join(dir, "other", "acl.conf")+"\n")
				if !settle(a) {
					t.Error("Refresh() after directory: lost its value: got changed=false, want true")
				}
				checkAll(t, a, map[string]ACLAction{"10.1.2.3": ACLDrop, "192.0.2.1": ACLRefuse})
				if !strings.Contains(log.joined(), "directory") || strings.Contains(log.joined(), "forwarding every query") {
					t.Errorf("want the failed reload to name directory and keep the rules; log:\n%s", log.joined())
				}
				if got := strings.Count(log.joined(), "keeping the last good rules"); got != 1 {
					t.Errorf("the failed reload should be logged once, got %d; log:\n%s", got, log.joined())
				}
			})
		})
	}
}

// An empty pair of quotes, double or single, is an empty value. It moves nothing, and the include already in reach is read.
func TestACLEmptyQuotedDirectoryDoesNotMove(t *testing.T) {
	for _, line := range []string{`directory: ""`, `directory: ''`} {
		t.Run(line, func(t *testing.T) {
			a, _, log := newACLTree(t, map[string]string{
				"unbound.conf": "directory: {dir}\n" + line + "\ninclude: acl.conf\n",
				"acl.conf":     "access-control: 10.1.2.3/32 deny\n",
			})
			checkAll(t, a, map[string]ACLAction{"10.1.2.3": ACLDrop, "192.0.2.1": ACLRefuse})
			if strings.Contains(log.joined(), "forwarding every query") || strings.Contains(log.joined(), "keeping the last good rules") {
				t.Errorf("an empty quoted directory must load; log:\n%s", log.joined())
			}
		})
	}
}
