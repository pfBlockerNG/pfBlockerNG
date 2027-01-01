package feedbundle

import (
	"strings"
	"testing"
)

// GIVEN a signed format-1 bundle with mirrors on a feed and on an alternate
// WHEN Open reads it THEN valid web addresses are taken, and non-web or credentialed mirrors are refused (#6713).
func TestBundleMirrorsValidation(t *testing.T) {
	sign := signer(t)
	type tree = map[string]any
	feed := func(c tree) tree {
		return c["catalog"].(tree)["ipv4"].(tree)["G4"].(tree)["feeds"].([]any)[0].(tree)
	}
	alternate := func(c tree) tree { return feed(c)["alternate"].([]any)[0].(tree) }
	plain := func(c tree) tree {
		return c["catalog"].(tree)["ipv6"].(tree)["G6"].(tree)["feeds"].([]any)[0].(tree)
	}

	c := content(t)
	plain(c)["id"] = "c-id"
	plain(c)["mirrors"] = []any{"https://m1.example/list", "https://m2.example/list"}
	alternate(c)["id"] = "b-id"
	alternate(c)["mirrors"] = []any{"https://alt-m1.example/list"}
	b, err := Open(sign(text(t, c)))
	if err != nil {
		t.Fatalf("Open of a bundle with valid mirrors = %v, want nil", err)
	}
	if got := b.Names().Feeds["ipv6"]["c-id"].Mirrors; len(got) != 2 || got[0] != "https://m1.example/list" || got[1] != "https://m2.example/list" {
		t.Errorf("ipv6 feed mirrors = %v, want [https://m1.example/list https://m2.example/list]", got)
	}
	if got := b.Names().Feeds["ipv4"]["b-id"].Mirrors; len(got) != 1 || got[0] != "https://alt-m1.example/list" {
		t.Errorf("alternate mirrors = %v, want [https://alt-m1.example/list]", got)
	}

	for want, change := range map[string]func(c tree){
		`"file:///etc/passwd" is not a web address`:  func(c tree) { plain(c)["mirrors"] = []any{"file:///etc/passwd"} },
		`"mailto:a@b" is not a web address`:          func(c tree) { alternate(c)["mirrors"] = []any{"mailto:a@b"} },
		`"https:///x" is not a web address`:          func(c tree) { plain(c)["mirrors"] = []any{"https:///x"} },
		`"javascript:alert(1)" is not a web address`: func(c tree) { plain(c)["mirrors"] = []any{"javascript:alert(1)"} },
		`credentials or headers has no mirrors`:      func(c tree) { feed(c)["mirrors"] = []any{"https://m.example/list"} },
		`C: a feed with credentials or headers`: func(c tree) {
			plain(c)["headers"] = tree{"X-Key": "k"}
			plain(c)["mirrors"] = []any{"https://m.example/list"}
		},
		`B: a feed with credentials or headers`: func(c tree) {
			alternate(c)["basic"] = []any{"u", "p"}
			alternate(c)["mirrors"] = []any{"https://m.example/list"}
		},
		`C: a feed with credentials`: func(c tree) {
			plain(c)["url"] = "https://u:p@c.example/list"
			plain(c)["mirrors"] = []any{"https://m.example/list"}
		},
		`C: a feed with credentials or `: func(c tree) {
			plain(c)["url"] = "https://c.example/_API_KEY_/list"
			plain(c)["mirrors"] = []any{"https://m.example/list"}
		},
		`"https://u:p@m.example/list" has a login`: func(c tree) { plain(c)["mirrors"] = []any{"https://u:p@m.example/list"} },
		`"https://m.example/list" is there twice`: func(c tree) {
			plain(c)["mirrors"] = []any{"https://m.example/list", "https://m.example/list"}
		},
		`"https://c.example/moved" is there twice`: func(c tree) {
			plain(c)["url"] = "https://c.example/moved"
			plain(c)["mirrors"] = []any{"https://c.example/moved"}
		},
		`within "/ipv6/G6/feeds/0/mirrors"`: func(c tree) { plain(c)["mirrors"] = "https://m.example/list" },
	} {
		c := content(t)
		change(c)
		if b, err := Open(sign(text(t, c))); err == nil || !strings.Contains(err.Error(), want) || b != nil {
			t.Errorf("Open = %+v, %v; want an error containing %q", b, err, want)
		}
	}
}
