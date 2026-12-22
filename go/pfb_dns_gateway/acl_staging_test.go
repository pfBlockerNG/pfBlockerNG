package main

import (
	"fmt"
	"io/fs"
	"os"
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

// leaseGlobChurn makes one local-data file under dir appear, or removes it, on each call, so a glob of lease files
// changes before a Refresh. A file that appears is a different size each time.
func leaseGlobChurn(t *testing.T, dir string) func() {
	t.Helper()
	n := 0
	var cur string
	return func() {
		t.Helper()
		if cur != "" {
			if err := os.Remove(cur); err != nil {
				t.Fatal(err)
			}
			cur = ""
			return
		}
		n++
		cur = filepath.Join(dir, fmt.Sprintf("lease%d.conf", n))
		body := "local-data: \"" + strings.Repeat("b", n) + ".example. A 192.0.2.2\"\n"
		if err := os.WriteFile(cur, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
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

// stillWaiting counts log lines that say "still waiting". naming is how many also carry path.
func stillWaiting(log *capturedLog, path string) (naming, other int) {
	for _, line := range strings.Split(log.joined(), "\n") {
		if !strings.Contains(line, "still waiting") {
			continue
		}
		if strings.Contains(line, path) {
			naming++
		} else {
			other++
		}
	}
	return naming, other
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

// The same allow-to-deny change, with a glob of lease files whose match appears or disappears before every Refresh.
func TestACLAllowToDenyServesOnTheSecondRefreshWhileLeaseGlobFilesComeAndGo(t *testing.T) {
	a, dir, log := newACLTree(t, map[string]string{
		"unbound.conf":     "include: {dir}/acl.conf\ninclude: {dir}/leases/*\n",
		"acl.conf":         aclText("10.0.0.0/8 allow"),
		"leases/base.conf": "local-data: \"base.example. A 192.0.2.1\"\n",
	})
	checkLookup(t, a, "10.1.1.1", ACLForward)
	churn := leaseGlobChurn(t, filepath.Join(dir, "leases"))
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	churn()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	if t.Failed() {
		return
	}
	churn()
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
	churn()
	a.Refresh()
	a.Refresh()
	if got := log.joined(); got != logged {
		t.Errorf("later lease-glob changes added a log line: got %q, want %q", got, logged)
	}
}

// An include of an ACL file added to the config, and one removed, is in force on the second Refresh, not the
// first, while the lease file keeps changing.
func TestACLAddedOrRemovedIncludeServesOnTheSecondRefreshWhileTheLeaseFileChanges(t *testing.T) {
	t.Run("include added", func(t *testing.T) {
		a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
		extra := filepath.Join(dir, "extra.conf")
		if err := os.WriteFile(extra, []byte(aclText("10.1.0.0/16 deny")), 0o644); err != nil {
			t.Fatal(err)
		}
		checkLookup(t, a, "10.1.1.1", ACLForward)
		lease()
		rewriteFile(t, filepath.Join(dir, "unbound.conf"),
			"include: "+filepath.Join(dir, "leases.conf")+"\ninclude: "+extra+"\n"+aclText("10.0.0.0/8 allow"))
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		if t.Failed() {
			return
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLDrop)
	})
	t.Run("include removed", func(t *testing.T) {
		a, dir, _ := newACLTree(t, map[string]string{
			"unbound.conf": "include: {dir}/leases.conf\ninclude: {dir}/extra.conf\n" + aclText("10.0.0.0/8 allow"),
			"extra.conf":   aclText("10.1.0.0/16 deny"),
			"leases.conf":  "local-data: \"start.example. A 192.0.2.1\"\n",
		})
		lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
		checkLookup(t, a, "10.1.1.1", ACLDrop)
		lease()
		rewriteFile(t, filepath.Join(dir, "unbound.conf"),
			"include: "+filepath.Join(dir, "leases.conf")+"\n"+aclText("10.0.0.0/8 allow"))
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLDrop)
		if t.Failed() {
			return
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
	})
}

// A file with no row gains its first rows while it is still being written: the first read is only a broad refuse,
// the next adds the allow under it. A new deny in another ACL file is already waiting and unchanged by then, and the
// lease file changes before every Refresh. The half-written refuse never serves, nor does the settled deny without
// the new rows. All of them serve once the new file has been unchanged for one Refresh.
func TestACLHalfWrittenFirstRowsNeverServeUntilThatFileIsUnchanged(t *testing.T) {
	a, dir, _ := newACLTree(t, map[string]string{
		"unbound.conf": "include: {dir}/settled.conf\ninclude: {dir}/growing.conf\ninclude: {dir}/leases.conf\n",
		"settled.conf": aclText("10.0.0.0/8 allow", "10.8.0.0/16 deny"),
		"growing.conf": "# no row yet\n",
		"leases.conf":  "local-data: \"start.example. A 192.0.2.1\"\n",
	})
	lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
	served := 0
	defer a.watchServed(func() { served++ })()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLForward)
	checkLookup(t, a, "10.8.1.1", ACLDrop)

	growing := filepath.Join(dir, "growing.conf")
	head := aclText("10.0.0.0/8 refuse")
	lease()
	rewriteFile(t, filepath.Join(dir, "settled.conf"), aclText("10.0.0.0/8 allow", "10.8.0.0/16 deny", "10.9.0.0/16 deny"))
	a.Refresh()
	checkLookup(t, a, "10.9.1.1", ACLForward) // read, not yet in force

	lease()
	rewriteFile(t, growing, head)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward) // the broad refuse is not in force
	checkLookup(t, a, "10.2.1.1", ACLForward)
	checkLookup(t, a, "10.8.1.1", ACLDrop)
	checkLookup(t, a, "10.9.1.1", ACLForward) // nor is the settled deny without the rows of the other file
	if served != 0 {
		t.Errorf("served() for the half-written refuse: got %d, want 0", served)
	}
	if t.Failed() {
		return
	}

	lease()
	rewriteFile(t, growing, head+aclText("10.1.0.0/16 allow"))
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.1.1", ACLForward) // the allow served so far, not yet the new refuse
	checkLookup(t, a, "10.9.1.1", ACLForward)
	if served != 0 {
		t.Errorf("served() for the read of the finished file: got %d, want 0", served)
	}
	if t.Failed() {
		return
	}

	lease()
	a.Refresh()
	checkLookup(t, a, "10.2.1.1", ACLRefuse)
	if t.Failed() {
		return
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.8.1.1", ACLDrop)
	checkLookup(t, a, "10.9.1.1", ACLDrop)
	if served != 1 {
		t.Errorf("served() once the new file had stayed unchanged: got %d, want 1", served)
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

// The file that held the rows is missing for one Refresh, then comes back with new rows. Named by a plain include,
// the load fails and the old rows stay. Matched by a glob, the load does not fail, and the old rows still stay.
// The new rows serve one Refresh after the file is back and unchanged, whatever the lease file does.
func TestACLMissingFileForOneRefreshThenBackKeepsTheOldRowsUntilItIsUnchanged(t *testing.T) {
	t.Run("plain include", func(t *testing.T) {
		a, dir, log := newACLTree(t, map[string]string{
			"unbound.conf": "include: {dir}/acl.conf\ninclude: {dir}/leases.conf\n",
			"leases.conf":  "local-data: \"start.example. A 192.0.2.1\"\n",
			"acl.conf":     aclText("10.0.0.0/8 allow"),
		})
		lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "11.1.1.1", ACLRefuse)
		acl := filepath.Join(dir, "acl.conf")
		if err := os.Remove(acl); err != nil {
			t.Fatal(err)
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "11.1.1.1", ACLRefuse)
		if got := strings.Count(log.joined(), "keeping the last good rules"); got != 1 {
			t.Errorf("missing plain include: got %d \"keeping the last good rules\" lines, want 1; log:\n%s", got, log.joined())
		}
		if strings.Contains(log.joined(), "forwarding every query") {
			t.Errorf("a missing include after a good load forwarded every client; log:\n%s", log.joined())
		}
		if t.Failed() {
			return
		}
		if err := os.WriteFile(acl, []byte(aclText("10.0.0.0/8 deny")), 0o644); err != nil {
			t.Fatal(err)
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		if t.Failed() {
			return
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLDrop)
		if got := loadedLines(log); got != 2 {
			t.Errorf("loaded lines once the file was back and unchanged: got %d, want 2; log:\n%s", got, log.joined())
		}
	})
	t.Run("glob", func(t *testing.T) {
		a, dir, log := newACLTree(t, map[string]string{
			"unbound.conf": "include: {dir}/acl.d/*.conf\ninclude: {dir}/leases.conf\n",
			"leases.conf":  "local-data: \"start.example. A 192.0.2.1\"\n",
			"acl.d/a.conf": aclText("10.0.0.0/8 allow"),
		})
		lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "11.1.1.1", ACLRefuse)
		acl := filepath.Join(dir, "acl.d", "a.conf")
		if err := os.Remove(acl); err != nil {
			t.Fatal(err)
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "11.1.1.1", ACLRefuse)
		if strings.Contains(log.joined(), "keeping the last good rules") || strings.Contains(log.joined(), "forwarding every query") {
			t.Errorf("a glob match that disappears failed the load; log:\n%s", log.joined())
		}
		if t.Failed() {
			return
		}
		if err := os.WriteFile(acl, []byte(aclText("10.0.0.0/8 deny")), 0o644); err != nil {
			t.Fatal(err)
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		if t.Failed() {
			return
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLDrop)
		if got := loadedLines(log); got != 2 {
			t.Errorf("loaded lines once the glob match was back and unchanged: got %d, want 2; log:\n%s", got, log.joined())
		}
	})
}

// A file whose only line is an include, a directory: or an implicit allow decides which rows are read as much as one
// with a row does: read empty, then with only a comment, it holds the rules in force until it is whole again.
func TestACLFileWithOnlyADirectiveHoldsTheRulesWhileItIsRewritten(t *testing.T) {
	for _, c := range []struct{ name, line string }{
		{"include", "include: {dir}/rows.conf\n"},
		{"directory", "directory: {dir}/sub\n"},
		{"implicit allow", "access-control-view: 10.1.0.0/16 v\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, dir, log := newACLTree(t, map[string]string{
				"unbound.conf":   "directory: {dir}\naccess-control: 10.0.0.0/8 deny\ninclude: {dir}/directive.conf\ninclude: rel.conf\n",
				"directive.conf": c.line,
				"rows.conf":      aclText("10.1.0.0/16 allow"),
				"rel.conf":       "",
				"sub/rel.conf":   aclText("10.1.0.0/16 allow"),
			})
			checkLookup(t, a, "10.1.1.1", ACLForward)
			for _, body := range []string{"", "# being written\n", strings.ReplaceAll(c.line, "{dir}", dir)} {
				rewriteFile(t, filepath.Join(dir, "directive.conf"), body)
				a.Refresh()
				checkLookup(t, a, "10.1.1.1", ACLForward)
			}
			if a.Refresh(); loadedLines(log) != 2 {
				t.Errorf("loaded lines once the file is whole and unchanged: got %d, want 2; log:\n%s", loadedLines(log), log.joined())
			}
			checkLookup(t, a, "10.1.1.1", ACLForward)
		})
	}
}

// A file that counts and changes on every Refresh holds the new rows back. The 9th Refresh after the one that
// first staged them does not log the wait. The 10th logs one line that says "still waiting" and names that file.
// Fifteen further changes do not log it again, and the old rows stay in force. Once the file is unchanged the new
// rows serve. A second episode logs a second line on its own 10th.
func TestACLFileChangingEveryRefreshLogsStillWaitingOnceOnTheTenth(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 allow"))
	log := &capturedLog{}
	a := NewACL(path, log.logf)
	checkLookup(t, a, "10.1.1.1", ACLForward)

	// The refresh that first stages the rows is not one of the ten.
	rewriteFile(t, path, aclText("10.0.0.0/8 deny"))
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	if t.Failed() {
		return
	}
	for range 9 {
		rewriteFile(t, path, aclText("10.0.0.0/8 deny"))
		a.Refresh()
	}
	if naming, other := stillWaiting(log, path); naming != 0 || other != 0 {
		t.Errorf("on the 9th Refresh after the rows were first staged: got %d \"still waiting\" lines naming %s and %d others, want 0 and 0; log:\n%s", naming, path, other, log.joined())
		return
	}
	rewriteFile(t, path, aclText("10.0.0.0/8 deny"))
	a.Refresh()
	if naming, other := stillWaiting(log, path); naming != 1 || other != 0 {
		t.Errorf("on the 10th Refresh after the rows were first staged: got %d \"still waiting\" lines naming %s and %d others, want 1 and 0; log:\n%s", naming, path, other, log.joined())
		return
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)
	for range 15 {
		rewriteFile(t, path, aclText("10.0.0.0/8 deny"))
		a.Refresh()
	}
	if naming, other := stillWaiting(log, path); naming != 1 || other != 0 {
		t.Errorf("after 15 further changes: got %d \"still waiting\" lines naming %s and %d others, want 1 and 0; log:\n%s", naming, path, other, log.joined())
		return
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	if t.Failed() {
		return
	}

	rewriteFile(t, path, aclText("10.0.0.0/8 refuse"))
	a.Refresh()
	for range 9 {
		rewriteFile(t, path, aclText("10.0.0.0/8 refuse"))
		a.Refresh()
	}
	if naming, other := stillWaiting(log, path); naming != 1 || other != 0 {
		t.Errorf("on the 9th Refresh of the second episode: got %d \"still waiting\" lines naming %s and %d others, want 1 and 0; log:\n%s", naming, path, other, log.joined())
		return
	}
	rewriteFile(t, path, aclText("10.0.0.0/8 refuse"))
	a.Refresh()
	if naming, other := stillWaiting(log, path); naming != 2 || other != 0 {
		t.Errorf("on the 10th Refresh of the second episode: got %d \"still waiting\" lines naming %s and %d others, want 2 and 0; log:\n%s", naming, path, other, log.joined())
		return
	}
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// Rows that are waiting, while only the lease file changes, never log "still waiting". served() runs once for the
// allow-to-deny change and not for later lease changes.
func TestACLRowsWaitingThroughLeaseChangesDoNotLogStillWaitingAndServedRunsOnce(t *testing.T) {
	a, dir, log, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	served := 0
	defer a.watchServed(func() { served++ })()
	leasePath := filepath.Join(dir, "leases.conf")
	rewriteFile(t, filepath.Join(dir, "acl.conf"), aclText("10.0.0.0/8 deny"))
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	if served != 0 {
		t.Errorf("served() on the refresh that read the new row: got %d, want 0", served)
	}
	if naming, other := stillWaiting(log, leasePath); naming+other != 0 {
		t.Errorf("the refresh that read the new row logged \"still waiting\" %d times, want 0; log:\n%s", naming+other, log.joined())
	}
	if t.Failed() {
		return
	}

	before := log.count()
	lease()
	a.Refresh()
	if naming, other := stillWaiting(log, leasePath); naming+other != 0 {
		t.Errorf("rows waiting while only the lease file changes: got %d \"still waiting\" lines, want 0; log:\n%s", naming+other, log.joined())
		return
	}
	if served != 1 {
		t.Errorf("served() for the allow-to-deny change while the lease file kept changing: got %d, want 1", served)
		return
	}
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	if got := log.count(); got != before+1 {
		t.Errorf("log lines when the new row went into force: got %d more, want 1; log:\n%s", got-before, log.joined())
		return
	}
	logged := log.count()
	lease()
	a.Refresh()
	a.Refresh()
	if served != 1 {
		t.Errorf("served() for a later lease change: got %d, want 1", served)
	}
	if got := log.count(); got != logged {
		t.Errorf("a later lease change added a log line: got %d lines, want %d; log:\n%s", got, logged, log.joined())
	}
}

// The first good load after a start that failed is staged. Clients stay forwarded until the next Refresh finds
// the file unchanged. A half-written deny is not served; the whole file (that deny, plus an allow under it) serves
// one Refresh after it was written. The same holds while a lease file keeps changing. A load that fails while
// those first rows wait leaves every client forwarded.
func TestACLFirstGoodLoadAfterAFailedStartWaitsForTheFilesToStayUnchanged(t *testing.T) {
	half := aclText("10.0.0.0/8 deny")
	whole := aclText("10.0.0.0/8 deny", "10.1.0.0/16 allow")
	wantForward := func(t *testing.T, a *ACL, when string) {
		t.Helper()
		for _, client := range []string{"10.1.1.1", "10.2.1.1"} {
			if got := a.Lookup(mustAddr(t, client)); got != ACLForward {
				t.Errorf("%s: Lookup(%s) got %s, want forward", when, client, got)
			}
		}
	}

	t.Run("half then whole", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access_lists.conf")
		a := NewACL(path, t.Logf)
		wantForward(t, a, "before any file")
		if t.Failed() {
			return
		}
		if err := os.WriteFile(path, []byte(half), 0o644); err != nil {
			t.Fatal(err)
		}
		a.Refresh()
		wantForward(t, a, "after the half-written deny was read")
		if t.Failed() {
			return
		}
		rewriteFile(t, path, whole)
		a.Refresh()
		wantForward(t, a, "after the whole file was read")
		if t.Failed() {
			return
		}
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLDrop)
	})

	t.Run("lease keeps changing", func(t *testing.T) {
		a, dir, _ := newACLTree(t, map[string]string{
			"unbound.conf": "include: {dir}/leases.conf\ninclude: {dir}/acl.conf\n",
			"leases.conf":  "local-data: \"start.example. A 192.0.2.1\"\n",
		})
		lease := leaseRewriter(t, filepath.Join(dir, "leases.conf"))
		acl := filepath.Join(dir, "acl.conf")
		wantForward(t, a, "before the acl file exists")
		if t.Failed() {
			return
		}
		if err := os.WriteFile(acl, []byte(half), 0o644); err != nil {
			t.Fatal(err)
		}
		lease()
		a.Refresh()
		wantForward(t, a, "after the half-written deny was read")
		if t.Failed() {
			return
		}
		rewriteFile(t, acl, whole)
		lease()
		a.Refresh()
		wantForward(t, a, "after the whole file was read")
		if t.Failed() {
			return
		}
		lease()
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLDrop)
	})

	t.Run("failed load while the first rows wait", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access_lists.conf")
		a := NewACL(path, t.Logf)
		if err := os.WriteFile(path, []byte(half), 0o644); err != nil {
			t.Fatal(err)
		}
		a.Refresh()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		a.Refresh()
		for _, client := range []string{"10.1.1.1", "10.2.1.1", "192.0.2.1"} {
			if got := a.Lookup(mustAddr(t, client)); got != ACLForward {
				t.Errorf("after the load failed while the first rows waited: Lookup(%s) got %s, want forward", client, got)
			}
		}
	})
}

// writeDuringRead is a file that another process adds a row to when the walk first reads from it.
type writeDuringRead struct {
	*os.File
	write func()
}

func (f *writeDuringRead) Read(p []byte) (int, error) {
	if f.write != nil {
		f.write()
		f.write = nil
	}
	return f.File.Read(p)
}

// A write that lands after a file was opened and before its last line was read shows as a change, so the rows of that
// read never settle: the file's identity is taken before the read, not after it.
func TestACLWriteDuringTheReadShowsAsAChange(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 deny"))
	for _, c := range []struct {
		name  string
		write func()
		want  bool
	}{
		{"no write", nil, false},
		{"a row added", func() {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString(aclText("10.1.0.0/16 allow")); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newConfWalker(func(path string) (fs.File, error) {
				f, err := os.Open(path)
				return &writeDuringRead{f, c.write}, err
			})
			if err := w.file(path, 0); err != nil {
				t.Fatal(err)
			}
			if got := w.deps.changed(); got != c.want {
				t.Errorf("changed() after the read: got %t, want %t", got, c.want)
			}
		})
	}
}

// The rows that go into force while another file changes are those of the load before, whose files are known to have been
// unchanged throughout. The load that finds them unchanged may itself read a file as it is being rewritten.
func TestACLRowsServedAreThoseOfTheLoadProvenUnchanged(t *testing.T) {
	a, dir, _, lease := aclAndLease(t, aclText("10.0.0.0/8 allow"))
	acl := filepath.Join(dir, "acl.conf")
	rewriteFile(t, acl, aclText("10.0.0.0/8 deny"))
	a.Refresh()
	open := a.open
	a.open = func(path string) (fs.File, error) {
		f, err := os.Open(path)
		if path != acl {
			return f, err
		}
		return &writeDuringRead{f, func() { rewriteFile(t, acl, aclText("10.0.0.0/8 refuse")) }}, err
	}
	lease()
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop) // the rows read before, not those just read
	a.open = open
	settle(a)
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
}
