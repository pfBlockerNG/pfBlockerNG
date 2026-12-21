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

// Unbound moves only when its chdir succeeds: a directory it may not enter leaves it where it was.
func TestACLDirectoryUnboundMayNotEnterLeavesItWhereItWas(t *testing.T) {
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
	b := NewACL(filepath.Join(dir, "unbound.conf"), t.Logf)
	checkLookup(t, b, "10.1.2.3", ACLDrop)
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
		"unbound.conf": "include: '{dir}/acl.conf'\n",
		"acl.conf":     aclText("10.1.0.0/16 deny"),
	})
	checkLookup(t, a, "10.1.2.3", ACLForward)
	if !strings.Contains(log.joined(), "forwarding every query") {
		t.Errorf("want the load to fail; log:\n%s", log.joined())
	}
}
