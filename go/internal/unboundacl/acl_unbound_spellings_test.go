package unboundacl

import (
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

func TestACLImplicitAllowReadsAnEscapedQuoteInTheViewName(t *testing.T) {
	a := newACL(t, "access-control-view: 10.1.0.0/16 \"test\\\"view\"\n")
	checkLookup(t, a, "10.1.1.1", ACLForward)
}

// Unbound reads a last line that no newline ends, at startup and on every reload.
func TestACLUnterminatedLastRowIsReadAtStartup(t *testing.T) {
	a := newACL(t, "access-control: 10.0.0.0/8 allow\naccess-control: 10.1.0.0/16 deny")
	checkLookup(t, a, "10.1.1.1", ACLDrop)
	checkLookup(t, a, "10.9.9.9", ACLForward)
	checkLookup(t, a, "11.1.1.1", ACLRefuse)
}

func TestACLUnterminatedLastRowIsReadOnReload(t *testing.T) {
	path := writeACLFile(t, aclText("10.0.0.0/8 allow"))
	a := NewACL(path, t.Logf)
	rewriteFile(t, path, "access-control: 10.0.0.0/8 allow\naccess-control: 10.1.0.0/16 refuse")
	settle(a)
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
	checkLookup(t, a, "10.9.9.9", ACLForward)
}

// An over-long last line is skipped whether or not a newline ends it; its unread end is not a row of its own.
func TestACLOverLongUnterminatedLastLineIsSkipped(t *testing.T) {
	a := newACL(t, aclText("11.0.0.0/8 deny")+strings.Repeat(" ", maxACLLine+100)+"access-control: 10.0.0.0/8 deny")
	checkLookup(t, a, "11.1.1.1", ACLDrop)
	checkLookup(t, a, "10.1.1.1", ACLRefuse)
}

// A write cut inside its last row: `refuse_non_local` cut to `refuse`, and an include path cut short, to a name that
// is no file or to one that is. Each completed write adds a row, so its reload shows.
func TestACLWriteCutInsideTheLastLineKeepsTheRules(t *testing.T) {
	t.Run("row", func(t *testing.T) {
		path := writeACLFile(t, aclText("10.0.0.0/8 allow"))
		a := NewACL(path, t.Logf)
		rewriteFile(t, path, "access-control: 10.0.0.0/8 refuse")
		a.Refresh()
		checkLookup(t, a, "10.1.1.1", ACLForward)
		rewriteFile(t, path, aclText("10.0.0.0/8 refuse_non_local", "10.2.0.0/16 deny"))
		settle(a)
		checkLookup(t, a, "10.1.1.1", ACLForward)
		checkLookup(t, a, "10.2.1.1", ACLDrop)
	})
	for _, cut := range []string{"a.c", "a.conf"} {
		t.Run("include cut to "+cut, func(t *testing.T) {
			a, dir, _ := newACLTree(t, map[string]string{
				"unbound.conf": "include: {dir}/a.conf2\n",
				"a.conf":       aclText("10.0.0.0/8 deny"),
				"a.conf2":      aclText("10.0.0.0/8 allow"),
			})
			conf := filepath.Join(dir, "unbound.conf")
			rewriteFile(t, conf, "include: "+filepath.Join(dir, cut))
			a.Refresh()
			checkLookup(t, a, "10.1.1.1", ACLForward)
			rewriteFile(t, conf, "include: "+filepath.Join(dir, "a.conf2")+"\n"+aclText("10.2.0.0/16 refuse"))
			settle(a)
			checkLookup(t, a, "10.1.1.1", ACLForward)
			checkLookup(t, a, "10.2.1.1", ACLRefuse)
		})
	}
}
