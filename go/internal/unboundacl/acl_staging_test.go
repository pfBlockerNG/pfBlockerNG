package unboundacl

import (
	"path/filepath"
	"strings"
	"testing"
)

// leaseRewriter rewrites path with local-data lines only, a longer line on each call, so the file never holds an
// ACL row. Call it before a Refresh.
func leaseRewriter(t *testing.T, path string) func() {
	t.Helper()
	n := 0
	return func() {
		t.Helper()
		n++
		rewriteFile(t, path, "local-data: \""+strings.Repeat("a", n)+".example. A 192.0.2.1\"\n")
	}
}

func aclAndLease(t *testing.T, aclBody string) (*ACL, string, *capturedLog, func()) {
	t.Helper()
	a, dir, log := newACLTree(t, map[string]string{
		"unbound.conf": "include: {dir}/acl.conf\ninclude: {dir}/leases.conf\n",
		"acl.conf":     aclBody,
		"leases.conf":  "local-data: \"start.example. A 192.0.2.1\"\n",
	})
	return a, dir, log, leaseRewriter(t, filepath.Join(dir, "leases.conf"))
}

func loadedLines(log *capturedLog) int {
	return strings.Count(log.joined(), "acl: loaded")
}

// An allow changed to deny is in force on the second Refresh, while the lease file is rewritten before every
// Refresh. The loaded line for that change is logged once. Later lease rewrites add no log line.
func TestACLAllowToDenyServesOnTheSecondRefreshWhileTheLeaseFileChanges(t *testing.T) {
	a, dir, log, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	checkLookup(t, a, "10.1.1.1", ACLForward)
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward) // read, not yet in force
	if t.Failed() {
		return
	}
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	if t.Failed() {
		return
	}
	if got := loadedLines(log); got != 2 {
		t.Errorf("loaded lines once the deny is in force: got %d, want 2 (the start and this change); log:\n%s", got, log.joined())
		return
	}
	logged := log.joined()
	lease()
	a.Refresh()
	a.Refresh() // would log a load that the lease rewrite had only staged
	if got := log.joined(); got != logged {
		t.Errorf("later lease changes added a log line: got %q, want %q", got, logged)
	}
}

// A file that held rows is read empty, then as only a comment, then partly written, then whole, on successive
// Refreshes, with the lease file changing each time. The old rows serve throughout. The new rows serve one
// Refresh after the whole write.
func TestACLEmptiedThenRewrittenFileKeepsOldRowsUntilOneRefreshAfterTheWholeWrite(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLForward)
	acl := filepath.Join(dir, "acl.conf")
	steps := []string{
		"",
		"# comment only\n",
		aclText("10.0.0.0/8 deny"),
		aclText("10.0.0.0/8 deny", "10.1.0.0/16 allow"),
	}
	for _, body := range steps {
		lease()
		rewriteFile(t, acl, body)
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLForward)
		if t.Failed() {
			return
		}
	}
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLDrop)
}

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
	if count := strings.Count(log.joined(), "still waiting"); count != 0 {
		t.Errorf("\"still waiting\" lines: got %d, want 0; log:\n%s", count, log.joined())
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

func TestACLPreviouslyStagedContributorStillHasToSettle(t *testing.T) {
	a, dir, _, _ := aclAndLease(t, aclText("10.0.0.0/8 deny"))
	file := filepath.Join(dir, "leases.conf")
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 refuse"))
	for _, text := range []string{aclText("10.1.0.0/16 deny"), "", "# being rewritten\n"} {
		rewriteFile(t, file, text)
		a.Refresh()
		checkLookup(t, a, "10.2.1.1", ACLDrop)
	}
	rewriteFile(t, file, aclText("10.1.0.0/16 deny"))
	settle(a)
	checkLookup(t, a, "10.2.1.1", ACLRefuse)
}
