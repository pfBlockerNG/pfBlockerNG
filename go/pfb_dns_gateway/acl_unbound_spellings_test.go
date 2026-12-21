package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Unbound reads a prefix length with atoi(3): a leading `+` and leading zeros are read too, so `/08` is /8. A zero
// length must be written `0`, and a length over the family's width is refused; Unbound will not load either row.
// TestACLOracleRowsUnboundReadsAndTheGatewayMissed checks the lengths Unbound reads against a running Unbound; it does
// not start on the refused ones.
func TestACLPrefixLengthIsReadTheWayUnboundReadsIt(t *testing.T) {
	read := []struct{ name, row, inside, outside string }{
		{"leading zero", "10.0.0.0/08 deny", "10.200.1.1", "11.1.1.1"},
		{"two leading zeros", "10.0.0.0/008 deny", "10.200.1.1", "11.1.1.1"},
		{"plus sign", "10.0.0.0/+8 deny", "10.200.1.1", "11.1.1.1"},
		{"plus sign and leading zero", "10.0.0.0/+08 deny", "10.200.1.1", "11.1.1.1"},
		{"leading zero, two digits", "10.1.0.0/016 deny", "10.1.200.1", "10.2.1.1"},
		{"IPv6 leading zero", "fc00::/07 deny", "fd00::1", "fe00::1"},
		{"IPv6 leading zero, three digits", "2001:db8::/032 deny", "2001:db8:ffff::1", "2001:db9::1"},
		{"quoted, leading zero", `"10.0.0.0/08" deny`, "10.200.1.1", "11.1.1.1"},
	}
	for _, c := range read {
		t.Run(c.name, func(t *testing.T) {
			a := newACL(t, aclText(c.row))
			checkLookup(t, a, c.inside, ACLDrop)
			checkLookup(t, a, c.outside, ACLRefuse)
		})
	}

	// Each refused row is followed by a good deny that proves the reader carried on.
	refused := []struct{ name, row, inside string }{
		{"zero written 00", "10.0.0.0/00 deny", "10.1.1.1"},
		{"zero written +0", "10.0.0.0/+0 deny", "10.1.1.1"},
		{"sign without digits", "10.0.0.0/+ deny", "10.1.1.1"},
		{"minus sign", "10.0.0.0/-8 deny", "10.1.1.1"},
		{"two signs", "10.0.0.0/++8 deny", "10.1.1.1"},
		{"over 32 after its leading zero", "10.0.0.0/033 deny", "10.1.1.1"},
		{"IPv6 over 128 after its leading zero", "2001:db8::/0129 deny", "2001:db8::1"},
	}
	for _, c := range refused {
		t.Run("refused: "+c.name, func(t *testing.T) {
			a := newACL(t, aclText(c.row, "12.0.0.0/8 deny"))
			checkLookup(t, a, c.inside, ACLRefuse)
			checkLookup(t, a, "12.1.1.1", ACLDrop)
		})
	}

	t.Run("zero written 0 is every address", func(t *testing.T) {
		a := newACL(t, aclText("0.0.0.0/0 deny"))
		checkLookup(t, a, "203.0.113.1", ACLDrop)
	})
}

// atoi(3) skips leading blanks and stops at the first non-digit, so Unbound reads `/8x` and a quoted `/ 8` as /8; its
// own checks then refuse a zero length not written `0`, a negative one and one over the family's width.
func TestACLPrefixLengthStopsAtTheFirstNonDigitAsUnboundDoes(t *testing.T) {
	read := []struct{ name, row, inside, outside string }{
		{"trailing letter", "10.0.0.0/8x deny", "10.200.1.1", "11.1.1.1"},
		{"leading zero and trailing text", "10.0.0.0/08abc deny", "10.200.1.1", "11.1.1.1"},
		{"second slash", "10.0.0.0/8/9 deny", "10.200.1.1", "11.1.1.1"},
		{"hash inside the word", "10.0.0.0/8#x deny", "10.200.1.1", "11.1.1.1"},
		{"blank after the slash, quoted", `"10.0.0.0/ 8" deny`, "10.200.1.1", "11.1.1.1"},
		{"tab after the slash, quoted", "\"10.0.0.0/\t+8\" deny", "10.200.1.1", "11.1.1.1"},
		{"IPv6 trailing text", "fc00::/7abc deny", "fd00::1", "fe00::1"},
	}
	for _, c := range read {
		t.Run(c.name, func(t *testing.T) {
			a := newACL(t, aclText(c.row))
			checkLookup(t, a, c.inside, ACLDrop)
			checkLookup(t, a, c.outside, ACLRefuse)
		})
	}
	for _, c := range []struct{ name, row, inside string }{
		{"no digit before the text", "10.0.0.0/x8 deny", "10.1.1.1"},
		{"zero with trailing text", "10.0.0.0/0x deny", "10.1.1.1"},
		{"sign then sign", "10.0.0.0/+-8 deny", "10.1.1.1"},
		{"minus zero", "10.0.0.0/-0 deny", "10.1.1.1"},
		{"over 32 with trailing text", "10.0.0.0/33x deny", "10.1.1.1"},
		{"a long run of digits", "10.0.0.0/99999999999999999999 deny", "10.1.1.1"},
	} {
		t.Run("refused: "+c.name, func(t *testing.T) {
			a := newACL(t, aclText(c.row, "12.0.0.0/8 deny"))
			checkLookup(t, a, c.inside, ACLRefuse)
			checkLookup(t, a, "12.1.1.1", ACLDrop)
		})
	}
}

// Unbound's lexer starts a comment only where a word starts; a `#` inside a word, quoted or not, is part of it.
func TestACLCommentStartsOnlyWhereAWordStarts(t *testing.T) {
	for _, c := range []struct {
		name, line string
		want       ACLAction // for 10.1.1.1
	}{
		{"comment straight after a quoted action", `access-control: 10.0.0.0/8 "deny"#note`, ACLDrop},
		{"comment straight after a quoted netblock and a blank", `access-control: "10.0.0.0/8" deny #note`, ACLDrop},
		{"hash inside a quoted netblock", `access-control: "10.0.0.0/8#x" deny`, ACLDrop},
		// Unbound will not load these: the action is `deny#note`, which it does not know. The gateway skips the row.
		{"hash inside the action", `access-control: 10.0.0.0/8 deny#note`, ACLRefuse},
		{"hash inside the action after a quoted netblock", `access-control: "10.0.0.0/8"deny#note`, ACLRefuse},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newACL(t, c.line+"\n"+aclText("12.0.0.0/8 deny"))
			checkLookup(t, a, "10.1.1.1", c.want)
			checkLookup(t, a, "12.1.1.1", ACLDrop)
		})
	}
}

// Unbound's lexer ends an unquoted word at a quote, and a quoted word at its closing quote, so a quoted netblock or
// action needs no blank before or after it. TestACLOracleRowsUnboundReadsAndTheGatewayMissed checks these spellings
// against a running Unbound.
func TestACLQuotedWordNeedsNoBlankNextToIt(t *testing.T) {
	read := []struct{ name, line string }{
		{"double-quoted netblock, action straight after", `access-control: "10.0.0.0/8"deny`},
		{"single-quoted netblock, action straight after", `access-control: '10.0.0.0/8'deny`},
		{"double-quoted action straight after the netblock", `access-control: 10.0.0.0/8"deny"`},
		{"single-quoted action straight after the netblock", `access-control: 10.0.0.0/8'deny'`},
		{"two quoted words, no blank between", `access-control: '10.0.0.0/8'"deny"`},
		{"netblock glued to the keyword, action straight after", `access-control:"10.0.0.0/8"deny`},
		{"trailing comment", `access-control: "10.0.0.0/8"deny # x`},
	}
	for _, c := range read {
		t.Run(c.name, func(t *testing.T) {
			a := newACL(t, c.line+"\n")
			checkLookup(t, a, "10.1.1.1", ACLDrop)
			checkLookup(t, a, "11.1.1.1", ACLRefuse)
		})
	}

	t.Run("implicit-allow netblock, view name straight after", func(t *testing.T) {
		a := newACL(t, `access-control-view: "10.0.0.0/8"v1`+"\n")
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "11.1.1.1", ACLRefuse)
	})

	// Unbound will not load either row; each is followed by a good deny that proves the reader carried on.
	for _, c := range []struct{ name, line string }{
		{"unterminated quote", `access-control: "10.0.0.0/8 deny`},
		{"a third word straight after the action", `access-control: "10.0.0.0/8"deny"x"`},
	} {
		t.Run("refused: "+c.name, func(t *testing.T) {
			a := newACL(t, c.line+"\n"+aclText("12.0.0.0/8 deny"))
			checkLookup(t, a, "10.1.1.1", ACLRefuse)
			checkLookup(t, a, "12.1.1.1", ACLDrop)
		})
	}
}

// Unbound reads a last line that no newline ends. The gateway reads one once a second reload finds the same text there,
// so a file caught while it is written is not read cut off by the reload that finds it; until then the rows read so far
// apply, or the last good rules.
func TestACLUnterminatedLastRowIsReadOnTheNextReload(t *testing.T) {
	var log capturedLog
	path := writeACLFile(t, "access-control: 10.0.0.0/8 allow\naccess-control: 10.1.0.0/16 deny")
	a := NewACL(path, log.logf)
	checkLookup(t, a, "10.1.1.1", ACLForward) // the rows read so far apply; the last one waits
	if !strings.Contains(log.joined(), "no newline ends the last line") {
		t.Errorf("the first read should say why it waits; log:\n%s", log.joined())
	}

	if !a.Refresh() {
		t.Fatal("Refresh() after a read that waited on an unterminated last line: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	checkLookup(t, a, "10.9.9.9", ACLForward)
	checkLookup(t, a, "11.1.1.1", ACLRefuse)
	if a.Refresh() {
		t.Error("Refresh() with nothing changed after the last line was read: got changed=true, want false")
	}
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// Saving a file without its final newline must not lift a deny in force, not even for one reload.
func TestACLSavingWithoutTheFinalNewlineKeepsTheDeny(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 allow", "10.1.0.0/16 deny"))
	a := NewACL(path, t.Logf)
	checkLookup(t, a, "10.1.1.1", ACLDrop)

	rewriteFile(t, path, strings.TrimSuffix(aclText("10.0.0.0/8 allow", "10.1.0.0/16 deny"), "\n"))
	for i := 1; i <= 2; i++ {
		if !a.Refresh() {
			t.Errorf("reload %d after the save: got changed=false, want true", i)
		}
		checkLookup(t, a, "10.1.1.1", ACLDrop)
		checkLookup(t, a, "10.9.9.9", ACLForward)
	}
}

// A writer that has truncated the file and written only part of its last row must not have that part read on the
// reload that finds it: a cut `deny_non_local` reads as `deny`. A last row that denies or refuses waits for one more
// reload; one that forwards is read at once, since no cut of it acts more strictly. No other row names the client, so
// each step has its own outcome: unmatched (refuse), `deny_non_local` (forward) and `deny` (drop).
func TestACLCutOffLastRowWaitsForTheNextReload(t *testing.T) {
	path := writeACLFile(t, aclText("11.0.0.0/8 allow"))
	a := NewACL(path, t.Logf)
	checkLookup(t, a, "10.1.1.1", ACLRefuse)

	rewriteFile(t, path, aclText("11.0.0.0/8 allow")+"access-control: 10.1.0.0/16 deny")
	if !a.Refresh() {
		t.Error("Refresh() after the cut-off write: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.1.1", ACLRefuse)

	rewriteFile(t, path, aclText("11.0.0.0/8 allow")+"access-control: 10.1.0.0/16 deny_non_local")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)

	rewriteFile(t, path, aclText("11.0.0.0/8 allow")+"access-control: 10.1.0.0/16 deny")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// The same holds for an `include:` on the unterminated last line, and for a row on the unterminated last line of an
// included file.
func TestACLUnterminatedLastLineOfAnyFileIsReadOnTheNextReload(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		before ACLAction // for 10.1.1.1 on the first load, which leaves the last line out
		want   ACLAction // for 10.1.1.1 once the next reload has read it
	}{
		// An include is read at once: a path cut short by a write in progress names no file and fails the load.
		{"include on the last line", map[string]string{
			"unbound.conf": "server:\ninclude: {dir}/b.conf",
			"b.conf":       aclText("10.1.0.0/16 deny"),
		}, ACLDrop, ACLDrop},
		{"include-toplevel on the last line", map[string]string{
			"unbound.conf": "server:\ninclude-toplevel: {dir}/b.conf",
			"b.conf":       "server:\n" + aclText("10.1.0.0/16 deny"),
		}, ACLDrop, ACLDrop},
		{"row on the last line of an included file", map[string]string{
			"unbound.conf": "server:\ninclude: {dir}/b.conf\n",
			"b.conf":       "access-control: 10.1.0.0/16 deny",
		}, ACLRefuse, ACLDrop},
		{"implicit-allow row on the last line", map[string]string{
			"unbound.conf": "server:\n" + aclText("10.0.0.0/8 deny") + "access-control-view: 10.1.0.0/16 v1",
		}, ACLForward, ACLForward}, // an implicit allow forwards, so it is read at once
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range c.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.ReplaceAll(content, "{dir}", dir)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			a := NewACL(filepath.Join(dir, "unbound.conf"), t.Logf)
			checkLookup(t, a, "10.1.1.1", c.before)
			a.Refresh()
			checkLookup(t, a, "10.1.1.1", c.want)
			checkLookup(t, a, "11.1.1.1", ACLRefuse)
		})
	}
}

// An over-long last line is skipped whether or not a newline ends it; its unread end is not a row of its own.
func TestACLOverLongUnterminatedLastLineIsSkipped(t *testing.T) {
	path := writeACLFile(t, aclText("11.0.0.0/8 deny")+strings.Repeat(" ", maxACLLine+100)+"access-control: 10.0.0.0/8 deny")
	var log capturedLog
	a := NewACL(path, log.logf)
	checkLookup(t, a, "11.1.1.1", ACLDrop)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
	checkLookup(t, a, "11.1.1.1", ACLDrop)
	if strings.Contains(log.joined(), "no newline") {
		t.Errorf("an over-long last line must not hold up the load; log:\n%s", log.joined())
	}
}

// A last line that is neither a row nor an include, such as a comment, needs no second reload: the first load is good.
func TestACLUnterminatedLastLineThatIsNoRowDoesNotHoldUpTheLoad(t *testing.T) {
	for _, last := range []string{"# end of the list", "include.example.com", "access-controlled"} {
		t.Run(last, func(t *testing.T) {
			var log capturedLog
			a := NewACL(writeACLFile(t, aclText("10.0.0.0/8 deny")+last), log.logf)
			checkLookup(t, a, "10.1.1.1", ACLDrop)
			if strings.Contains(log.joined(), "no newline") || a.Refresh() {
				t.Errorf("an unterminated %q must neither wait nor make the next tick reload; log:\n%s", last, log.joined())
			}
		})
	}
}

// Before the first good load, a load that waits on an unterminated last line serves the rows it did read: it does
// not forward every client for that second.
func TestACLFirstLoadServesTheRowsItReadWhileItsLastLineWaits(t *testing.T) {
	var log capturedLog
	a := NewACL(writeACLFile(t, aclText("11.0.0.0/8 deny")+"access-control: 10.1.0.0/16 deny"), log.logf)
	checkLookup(t, a, "11.1.1.1", ACLDrop)
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
	checkLookup(t, a, "12.1.1.1", ACLRefuse)
	if !strings.Contains(log.joined(), "no newline") || strings.Contains(log.joined(), "forwarding every query") {
		t.Errorf("the first load should name the waiting line and forward no one; log:\n%s", log.joined())
	}
	if !a.Refresh() {
		t.Fatal("Refresh() after a load that waited: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	checkLookup(t, a, "11.1.1.1", ACLDrop)
}

// Once an unterminated last row is read, a change to another file reloads at once, that row still in force: only
// text the previous reload did not find there waits.
func TestACLUnterminatedLastRowReadOnceStaysReadWhenAnotherFileChanges(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(other, []byte(aclText("11.0.0.0/8 deny")), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:\ninclude: "+other+"\naccess-control: 10.1.0.0/16 deny"), 0o644); err != nil {
		t.Fatal(err)
	}
	var log capturedLog
	a := NewACL(conf, log.logf)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)

	rewriteFile(t, other, aclText("11.0.0.0/8 refuse"))
	waited := strings.Count(log.joined(), "no newline")
	if !a.Refresh() {
		t.Fatal("Refresh() after another file changed: got changed=false, want true")
	}
	checkLookup(t, a, "11.1.1.1", ACLRefuse)
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	if got := strings.Count(log.joined(), "no newline"); got != waited {
		t.Errorf("a last row read before must not wait again; log:\n%s", log.joined())
	}
}

// A last row that forwards is read at once: every cut of it either forwards too or names no action, so reading it can
// never make the gateway stricter than Unbound. Before a first good load, the gateway then answers the client the row
// allows from the first second.
func TestACLUnterminatedLastRowThatForwardsIsReadAtOnce(t *testing.T) {
	var log capturedLog
	a := NewACL(writeACLFile(t, aclText("10.0.0.0/8 deny")+"access-control: 10.1.1.1/32 allow"), log.logf)
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.2.2", ACLDrop)
	if strings.Contains(log.joined(), "no newline") || a.Refresh() {
		t.Errorf("a last row that forwards must neither wait nor make the next tick reload; log:\n%s", log.joined())
	}
}

// While a last deny row waits, the rest of the reload is served: a row the same save added above it applies at once,
// and the waiting row's netblock keeps what the last good rules gave it (here nothing) until the next reload.
func TestACLWaitingLastRowDoesNotHoldBackTheRowsAboveIt(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 deny"))
	a := NewACL(path, t.Logf)
	checkLookup(t, a, "10.1.1.1", ACLDrop)

	rewriteFile(t, path, aclText("10.0.0.0/8 deny", "10.1.1.1/32 allow")+"access-control: 11.0.0.0/8 deny")
	if !a.Refresh() {
		t.Fatal("Refresh() after the save: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "11.1.1.1", ACLRefuse)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "11.1.1.1", ACLDrop)
}

// A waiting last deny row for a netblock the last good rules allowed keeps the allow until the next reload reads it.
func TestACLWaitingLastDenyKeepsTheActionInForceForItsNetblock(t *testing.T) {
	path := writeACLFile(t, aclText("10.1.0.0/16 allow", "12.0.0.0/8 deny"))
	a := NewACL(path, t.Logf)
	checkLookup(t, a, "10.1.1.1", ACLForward)

	rewriteFile(t, path, aclText("12.0.0.0/8 refuse")+"access-control: 10.1.0.0/16 deny")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "12.1.1.1", ACLRefuse)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLDrop)
}

// An `include:` on a last line no newline ends is read at once, so the rows after it in the including file, and those
// it includes, apply from the first load; a save that drops the final newline keeps the included denies in force.
func TestACLLastIncludeWithoutANewlineIsReadAtOnce(t *testing.T) {
	dir := t.TempDir()
	included := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(included, []byte(aclText("10.1.1.1/32 allow", "10.2.0.0/16 deny")), 0o644); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(dir, "a.conf")
	if err := os.WriteFile(inner, []byte(aclText("10.0.0.0/8 deny")+"include: "+included), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:\ninclude: "+inner+"\n"+aclText("10.3.3.3/32 allow")), 0o644); err != nil {
		t.Fatal(err)
	}
	var log capturedLog
	a := NewACL(conf, log.logf)
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.2.2", ACLDrop)
	checkLookup(t, a, "10.3.3.3", ACLForward)
	checkLookup(t, a, "10.4.4.4", ACLDrop)
	if strings.Contains(log.joined(), "no newline") || a.Refresh() {
		t.Errorf("a last include must neither wait nor make the next tick reload; log:\n%s", log.joined())
	}
}

// A last line caught before its row is complete (`10.1.1.1/32 al`) names no action, so nothing tells which netblock
// it will act on: the whole reload waits, and the rules in force stay until the next reload reads the line.
func TestACLLastLineCutBeforeItsActionHoldsBackTheReload(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 deny", "10.1.1.1/32 allow"))
	a := NewACL(path, t.Logf)
	checkLookup(t, a, "10.1.1.1", ACLForward)

	rewriteFile(t, path, aclText("10.0.0.0/8 deny")+"access-control: 10.1.1.1/32 al")
	if !a.Refresh() {
		t.Fatal("Refresh() after the cut-off write: got changed=false, want true")
	}
	checkLookup(t, a, "10.1.1.1", ACLForward)

	rewriteFile(t, path, aclText("10.0.0.0/8 deny")+"access-control: 10.1.1.1/32 allow")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	checkLookup(t, a, "10.2.2.2", ACLDrop)
}

// A row read before the waiting line for the same netblock applies until the waiting line is read; the action the
// last good rules gave that netblock does not replace it.
func TestACLWaitingLastRowKeepsARowReadAboveItForTheSameNetblock(t *testing.T) {
	path := writeACLFile(t, aclText("10.1.1.1/32 deny"))
	a := NewACL(path, t.Logf)
	checkLookup(t, a, "10.1.1.1", ACLDrop)

	rewriteFile(t, path, aclText("10.1.1.1/32 allow")+"access-control: 10.1.1.1/32 refuse")
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLForward)
	a.Refresh()
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
}
