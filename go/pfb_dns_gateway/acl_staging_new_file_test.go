package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The config gains a broad deny and an include of a new file, which is still being written before its first row, the
// allow that is the exception to that deny. The deny must not serve without it. A lease file that was there before
// changes at every reload and holds nothing back.
func TestACLNewIncludeStillBeingWrittenHoldsTheRowsAddedWithIt(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	exceptions := filepath.Join(dir, "exceptions.conf")
	if err := os.WriteFile(exceptions, []byte("# exceptions\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rewriteFile(t, filepath.Join(dir, "unbound.conf"), "include: "+filepath.Join(dir, "leases.conf")+"\n"+
		aclText("10.0.0.0/8 deny")+"include: "+exceptions+"\n")
	a.Refresh()
	for _, body := range []string{"# exceptions\n# to the deny\n", "# exceptions\n# to the deny\n" + aclText("10.1.0.0/16 allow")} {
		lease()
		rewriteFile(t, exceptions, body)
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLForward) // the deny waits as well
	}
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLDrop)
}

// The same for a new file a glob matches: once it is unchanged for one reload it holds nothing back.
func TestACLNewGlobMatchHoldsRowsOnlyUntilItIsUnchangedOnce(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf": "include: {dir}/acl.conf\ninclude: {dir}/leases/*\ninclude: {dir}/leases.conf\n",
		"acl.conf":     aclText("10.0.0.0/8 allow"),
		"leases.conf":  "",
	})
	lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
	if err := os.MkdirAll(filepath.Join(dir, "leases"), 0o755); err != nil {
		t.Fatal(err)
	}
	added := filepath.Join(dir, "leases", "new.conf")
	if err := os.WriteFile(added, []byte("# new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	a.Refresh()
	lease()
	rewriteFile(t, added, "# new, longer\n")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// A new file that is rewritten at every reload and never holds a row, as a lease list that has just been turned on, holds
// new rows back for ten reloads at most.
func TestACLNewFileWithoutRowsHoldsRowsForTenReloadsAtMost(t *testing.T) {
	a, dir, log := newACLTree(t, map[string]string{
		"unbound.conf": aclText("10.0.0.0/8 allow"),
		"leases.conf":  "",
	})
	lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
	rewriteFile(t, filepath.Join(dir, "unbound.conf"),
		aclText("10.0.0.0/8 deny")+"include: "+filepath.Join(dir, "leases.conf")+"\n")
	a.Refresh()
	for range 9 {
		lease()
		a.Refresh()
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	if naming, other := stillWaiting(log, filepath.Join(dir, "leases.conf")); naming+other != 0 {
		t.Errorf("\"still waiting\" lines: got %d, want 0; log:\n%s", naming+other, log.joined())
	}

	// Known by now, it holds the next change back no longer than any lease file.
	rewriteFile(t, filepath.Join(dir, "unbound.conf"),
		aclText("10.0.0.0/8 refuse")+"include: "+filepath.Join(dir, "leases.conf")+"\n")
	for range 2 {
		lease()
		a.Refresh()
	}
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
}

// After a failed start the main file is read while it is still being written, before its first row: every client is
// forwarded until it is whole, not refused for lack of a row.
func TestACLMainFileStillBeingWrittenAfterAFailedStartForwardsEveryone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unbound.conf")
	a := NewACL(path, t.Logf)
	for _, body := range []string{"# generated\n", "# generated\nserver:\n", "# generated\nserver:\n" + aclText("10.0.0.0/8 allow")} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "192.0.2.1", ACLForward)
	}
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "192.0.2.1", ACLRefuse)
}

// A file whose rows are gone, and whose going has gone into force, holds a later change back no longer.
func TestACLFileThatLostItsRowsNoLongerHoldsAChangeBack(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	leases := filepath.Join(dir, "leases.conf")
	rewriteFile(t, leases, aclText("10.1.0.0/16 deny"))
	settle(a)
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	lease()
	settle(a)
	checkLookup(t, a, "10.1.1.1", ACLForward)

	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 refuse"))
	for range 2 {
		lease()
		a.Refresh()
	}
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
}

// The include a start failed on appears and is still being written: it was named before but never read, so it is new.
func TestACLIncludeMissingAtTheStartIsWaitedForWhileItIsWritten(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf": aclText("10.0.0.0/8 deny") + "include: {dir}/late.conf\n",
	})
	late := filepath.Join(dir, "late.conf")
	for _, body := range []string{"#\n", "# late\n", "# late\n" + aclText("10.1.0.0/16 allow")} {
		if err := os.WriteFile(late, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLForward)
	}
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLDrop)
}

// The main file is waited for without limit, also before its first row.
func TestACLMainFileWithoutARowYetIsWaitedForWithoutLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unbound.conf")
	a := NewACL(path, t.Logf)
	body := "#"
	for range 15 {
		body += "#"
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		a.Refresh()
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
}

// A lease file that appeared while no rows were waiting is known when an ACL row changes later.
func TestACLLeaseFileThatAppearedEarlierHoldsNoLaterChangeBack(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf": "include: {dir}/acl.conf\ninclude: {dir}/leases*.conf\n",
		"acl.conf":     aclText("10.0.0.0/8 allow"),
	})
	leases := filepath.Join(dir, "leases4.conf")
	if err := os.WriteFile(leases, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a.Refresh()
	lease := leaseRewriter(t, leases)
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// An include the start could not open for lack of permission was never read, so it is new once it can be: the deny beside
// it waits while the file is still being written before its first row.
func TestACLIncludeUnreadableAtTheStartIsWaitedForWhileItIsWritten(t *testing.T) {
	if os.Getuid() == 0 {
		if os.Getenv("PFB_ACL_MODE_USER") == "" {
			runAsModeUser(t, "TestACLIncludeUnreadableAtTheStartIsWaitedForWhileItIsWritten")
			return
		}
		becomeModeUser(t)
	}
	dir := confTree(t, map[string]string{
		"unbound.conf": aclText("10.0.0.0/8 deny") + "include: {dir}/late.conf\n",
		"late.conf":    "#\n",
	})
	late := filepath.Join(dir, "late.conf")
	if err := os.Chmod(late, 0); err != nil {
		t.Fatal(err)
	}
	a := NewACL(filepath.Join(dir, "unbound.conf"), t.Logf)
	checkLookup(t, a, "10.2.1.1", ACLForward)
	if err := os.Chmod(late, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"# late\n", "# late, longer\n", aclText("10.1.0.0/16 allow")} {
		rewriteFile(t, late, body)
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLForward)
	}
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLDrop)
}

// A lease file that held a row only in a load that failed is a lease file again: it holds no change back.
func TestACLRowOnlyInAFailedLoadDoesNotMakeItsFileCount(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	conf := filepath.Join(dir, "unbound.conf")
	whole, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	rewriteFile(t, filepath.Join(dir, "leases.conf"), aclText("10.1.0.0/16 deny"))
	rewriteFile(t, conf, string(whole)+"include: "+filepath.Join(dir, "absent.conf")+"\n")
	a.Refresh()

	rewriteFile(t, conf, string(whole))
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	for range 2 {
		lease()
		a.Refresh()
	}
	checkLookup(t, a, "10.2.1.1", ACLDrop)
}

// A load that fails between the rules in force and a rewrite does not forget which files held rows: one of them, read
// empty and then with only a comment, still holds the rules in force.
func TestACLFilesThatHeldRowsAreRememberedAcrossAFailedLoad(t *testing.T) {
	a, dir, _, _ := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	leases, acl := filepath.Join(dir, "leases.conf"), filepath.Join(dir, "acl.conf")
	if err := os.Remove(leases); err != nil {
		t.Fatal(err)
	}
	a.Refresh()
	if err := os.WriteFile(leases, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", "# being written\n", aclText("10.0.0.0/8 deny")} {
		rewriteFile(t, acl, body)
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
	}
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// A lease file held a row in a load whose rows were waiting when a later load failed: the wait is over, and the file, a
// lease file again, holds the next change back no longer than any other.
func TestACLRowOnlyInAWaitEndedByAFailedLoadDoesNotMakeItsFileCount(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	conf := filepath.Join(dir, "unbound.conf")
	whole, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	rewriteFile(t, filepath.Join(dir, "leases.conf"), aclText("10.1.0.0/16 deny"))
	a.Refresh()
	lease()
	rewriteFile(t, conf, string(whole)+"include: "+filepath.Join(dir, "absent.conf")+"\n")
	a.Refresh()

	rewriteFile(t, conf, string(whole))
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	for range 2 {
		lease()
		a.Refresh()
	}
	checkLookup(t, a, "10.2.1.1", ACLDrop)
}

// A lease file first read by a load that failed is no new file for the rows of the next good one.
func TestACLLeaseFileReadByAFailedLoadIsKnown(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf": aclText("10.0.0.0/8 allow"),
		"leases.conf":  "",
	})
	conf, leases := filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "leases.conf")
	lease := leaseRewriter(t, leases)
	whole := aclText("10.0.0.0/8 deny") + "include: " + leases + "\n"
	rewriteFile(t, conf, whole+"include: "+filepath.Join(dir, "absent.conf")+"\n")
	a.Refresh()
	rewriteFile(t, conf, whole)
	for range 2 {
		checkLookup(t, a, "10.1.1.1", ACLForward)
		lease()
		a.Refresh()
	}
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// A lease file held a row in one load of a wait that still goes on: once the row is gone, the file holds the wait up no
// longer than any lease file, for it holds no row now and held none in the rules in force.
func TestACLRowThatCameAndWentDuringAWaitDoesNotMakeItsFileCount(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	rewriteFile(t, filepath.Join(dir, "leases.conf"), aclText("10.1.0.0/16 refuse"))
	a.Refresh()
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward) // the row went since the reload before
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}
