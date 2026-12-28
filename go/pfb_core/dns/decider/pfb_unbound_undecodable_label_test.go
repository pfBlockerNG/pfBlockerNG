// issue #5945: a label that is not UTF-8 makes the whole label list of a query unreadable. TLD Allow then judges the name by the last
// label of its printed name, so <0xff>.example.ru gets the verdict of example.ru. The root name has no TLD either way.
package decider

import (
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestTheTLDOfANameWithAnUndecodableLabelIsItsLastPrintedLabel(t *testing.T) {
	for _, c := range []struct{ qname, tld string }{
		{`\255.example.ru.`, "ru"},
		{`\255.example.RU.`, "ru"},
		{`www.\255.com.`, "com"},
		{`example.\255.`, `\255`},
		{`\255.`, `\255`},
		{".", ""},
		{"", ""},
	} {
		if got := getTld(opQstate(c.qname, RR_TYPE_A, "192.0.2.1")); got != c.tld {
			t.Errorf("getTld(%q) = %q, want %q", c.qname, got, c.tld)
		}
	}
}

func TestTLDAllowGivesANameWithAnUndecodableLabelTheVerdictOfItsTLD(t *testing.T) {
	// Given TLD Allow with com alone, which blocks an ordinary .org name and lets a .com name through
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := tldAllowSaved(nil, "com")
	if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(tldAllowPSL)}, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f := openOn(t, path, dns, policy)
	if !blockedBy(t, f, "www.example.org") || !forwards(t, f, "www.example.com") {
		t.Fatalf("before: www.example.org answers %v, www.example.com %v; want only www.example.org blocked",
			answers(t, f, "www.example.org"), answers(t, f, "www.example.com"))
	}

	// When a name with the byte 0xff in a label is queried, then its TLD decides
	for _, c := range []struct {
		name    string
		blocked bool
	}{{"\xff.example.org", true}, {"example.\xff", true}, {"\xff.example.com", false}, {"", false}} {
		if blockedBy(t, f, c.name) != c.blocked || forwards(t, f, c.name) == c.blocked {
			t.Errorf("%q answers %v, want blocked %t", c.name, answers(t, f, c.name), c.blocked)
		}
	}
}
