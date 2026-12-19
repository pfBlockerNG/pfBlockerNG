package decider

import (
	"testing"

	"golang.org/x/net/idna"
)

// With Wildcard Blocking on, a listed registrable domain the build accepted is a zone (the domain and every host below it),
// whatever its label holds: a label the strict PSL rule normaliser refuses (an underscore, an IDNA label that fails its
// round trip) never turns the entry into an exact name whose subdomains resolve.
func TestWildcardBlockingZonesEveryAcceptedRegistrableDomain(t *testing.T) {
	rules := pslMustParse(t, pslRuntimeAuthority)
	punycode := func(label string) string {
		t.Helper()
		ascii, err := idna.Punycode.ToASCII(label)
		if err != nil {
			t.Fatalf("Punycode.ToASCII(%q): %v", label, err)
		}
		return ascii
	}
	for _, c := range []struct{ shape, domain string }{
		{"control: an ordinary registrable domain", "example-tracker.de"},
		{"an underscore label", "foo_bar.com"},
		{"an RTL label opening with a digit", punycode("24\u0628\u0627\u0632\u06cc") + ".com"},
		{"a label opening with a combining mark", "xn--abc-jdc.com"}, // U+0301 then "abc": golang.org/x/net/idna refuses to encode it
		{"an Arabic-Indic digit in an LTR label", punycode("abc\u0661") + ".com"},
		{"an xn-- label that is not valid punycode", "xn--a.com"},
	} {
		if d, bucket := normaliseVerdict(c.domain, false); d != c.domain {
			t.Fatalf("%s: normaliseVerdict(%q) = %q, %q; the build must accept it for this test", c.shape, c.domain, d, bucket)
		}
		class, key := tldWildcardClassify(c.domain, rules, map[string]struct{}{}, true, nil)
		if class != DNSBL_CLASS_ZONE || key != c.domain {
			t.Errorf("%s: tldWildcardClassify(%q) = %q, %q; want %q, %q (its subdomains must stay blocked)",
				c.shape, c.domain, class, key, DNSBL_CLASS_ZONE, c.domain)
		}
	}
}

// The fallback for a name the strict normaliser refuses keeps the classifier's other rules: a host below a registrable
// domain stays exact, a listed suffix root or an excluded name stays exact, and a name with an empty label is never a zone.
func TestWildcardBlockingFallbackKeepsTheClassifierRules(t *testing.T) {
	rules := pslMustParse(t, pslRuntimeAuthority)
	set := func(values ...string) map[string]struct{} {
		out := map[string]struct{}{}
		for _, v := range values {
			out[v] = struct{}{}
		}
		return out
	}
	for _, c := range []struct {
		domain               string
		exclusion, blacklist map[string]struct{}
		class                string
	}{
		{"a.foo_bar.com", nil, nil, DNSBL_CLASS_DATA},              // a host below the registrable domain
		{"foo_bar.com", nil, set("com"), DNSBL_CLASS_DATA},         // suffix root blacklisted
		{"foo_bar.com", set("foo_bar.com"), nil, DNSBL_CLASS_DATA}, // the domain itself excluded
		{"foo_bar.github.io", nil, nil, DNSBL_CLASS_ZONE},          // registrable under a non-ICANN PSL suffix
		{"a..foo_bar.com", nil, nil, DNSBL_CLASS_DATA},             // an empty label
	} {
		class, key := tldWildcardClassify(c.domain, rules, c.exclusion, true, c.blacklist)
		if class != c.class || key != c.domain {
			t.Errorf("tldWildcardClassify(%q, exclusion=%v, blacklist=%v) = %q, %q; want %q, %q",
				c.domain, c.exclusion, c.blacklist, class, key, c.class, c.domain)
		}
	}
}
