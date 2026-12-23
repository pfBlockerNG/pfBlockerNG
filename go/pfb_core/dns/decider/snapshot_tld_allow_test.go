// issue #4806: TLD Allow and the PSL private switches feed the DNSBL build, so a saved change waits for the next Update: the
// answers follow the values the snapshot served was built with, not the settings Core holds.
package decider

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"os"
	"path/filepath"
	"testing"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

const tldAllowPSL = "// ===BEGIN ICANN DOMAINS===\ncom\norg\nio\n// ===END ICANN DOMAINS===\n" +
	"// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"

// tldAllowSaved is Core's settings with TLD Allow on for tlds (off without one) and dns' values over the defaults.
func tldAllowSaved(dnsOver map[string]any, tlds ...string) (dns, policy map[string]any) {
	dns, policy = coretest.Settings()
	for name, value := range dnsOver {
		dns[name] = value
	}
	var rows []any
	for _, tld := range tlds {
		rows = append(rows, map[string]any{"tld": tld})
	}
	if len(rows) > 0 {
		policy["tldAllow"], policy["tldAllowGtld"] = true, rows
	}
	return dns, policy
}

func openOn(t *testing.T, path string, dns, policy map[string]any) *Frontend {
	t.Helper()
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	return f
}

// Scenario: a snapshot is built with one value of a setting. When the other value is saved, then no answer changes: not at the
// settings notice, not at a temporary unlock, not in a Core started after the save. When the next Update builds with the saved
// value, then the answer changes, in the Core that runs and in one started later.
func TestASavedTLDAllowOrPSLPrivateChangeWaitsForTheNextUpdate(t *testing.T) {
	wildcard := []dnsbl.Feed{{Name: "Ads", Group: "DNSBL_G", LogFlag: "1", Rows: []string{"user.github.io"}}}
	for _, c := range []struct {
		name             string
		feeds            []dnsbl.Feed // none: TLD Allow alone blocks
		builtDNS, newDNS map[string]any
		built, saved     []string // the TLDs TLD Allow allows; none: TLD Allow off
		query            string
		blocked          bool // by the snapshot built first; the next build answers the opposite
	}{
		{name: "TLD Allow on to off", built: []string{"com"}, query: "example.org", blocked: true},
		{name: "TLD Allow off to on", saved: []string{"com"}, query: "example.org"},
		{name: "a TLD added to the selection", built: []string{"com"}, saved: []string{"com", "org"}, query: "example.org", blocked: true},
		{name: "a TLD removed from the selection", built: []string{"com", "org"}, saved: []string{"com"}, query: "example.org"},
		{name: "PSL private allow off to on", built: []string{"com"}, saved: []string{"com"}, newDNS: map[string]any{"pslAllowPrivate": true},
			query: "x.github.io", blocked: true},
		{name: "PSL private allow on to off", built: []string{"com"}, saved: []string{"com"}, builtDNS: map[string]any{"pslAllowPrivate": true},
			query: "x.github.io"},
		{name: "PSL private include on to off", feeds: wildcard, builtDNS: map[string]any{"tldWildcard": true},
			newDNS: map[string]any{"tldWildcard": true, "pslIncludePrivate": false}, query: "a.user.github.io", blocked: true},
		{name: "PSL private include off to on", feeds: wildcard, builtDNS: map[string]any{"tldWildcard": true, "pslIncludePrivate": false},
			newDNS: map[string]any{"tldWildcard": true}, query: "a.user.github.io"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
			set := dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(tldAllowPSL), TLDWildcard: true, Feeds: c.feeds}
			dns, policy := tldAllowSaved(c.builtDNS, c.built...)
			if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
				t.Fatalf("WriteSnapshot: %v", err)
			}
			want := func(f *Frontend, when string, blocked bool) {
				t.Helper()
				if blockedBy(t, f, c.query) != blocked || forwards(t, f, c.query) == blocked {
					t.Errorf("%s: %s answers %v, want blocked %t", when, c.query, answers(t, f, c.query), blocked)
				}
			}
			f := openOn(t, path, dns, policy)
			want(f, "as built", c.blocked)

			dns, policy = tldAllowSaved(c.newDNS, c.saved...)
			if err := f.SetSettings(dns, policy); err != nil {
				t.Fatalf("SetSettings: %v", err)
			}
			want(f, "after the save", c.blocked)
			f.SetUnlocks([]dnsbl.Unlock{{Domain: "other.example"}})
			want(f, "after a temporary unlock", c.blocked)
			want(openOn(t, path, dns, policy), "in a Core started after the save", c.blocked)

			if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
				t.Fatalf("WriteSnapshot: %v", err)
			}
			if err := f.Reload(nil); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			want(f, "after the next Update", !c.blocked)
			want(openOn(t, path, dns, policy), "in a Core started after the next Update", !c.blocked)
		})
	}
}

// Before the first build there is no snapshot to follow: a saved TLD Allow blocks nothing until an Update builds one.
func TestWithNoSnapshotBuiltYetASavedTLDAllowBlocksNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := coretest.Settings()
	f := openOn(t, path, dns, policy)
	dns, policy = tldAllowSaved(nil, "com")
	if err := f.SetSettings(dns, policy); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	if !forwards(t, f, "example.org") {
		t.Errorf("after the save: example.org answers %v, want it forwarded", answers(t, f, "example.org"))
	}
	if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(tldAllowPSL)}, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !blockedBy(t, f, "example.org") || !forwards(t, f, "example.com") {
		t.Errorf("after the first Update: example.org answers %v, example.com %v; want only example.org blocked",
			answers(t, f, "example.org"), answers(t, f, "example.com"))
	}
}

// A package upgrade finds the snapshot an earlier release wrote, which does not say what TLD Allow it was built with: it still
// loads, and the user's TLD Allow, taken from the settings, keeps blocking until the next Update writes a new file.
func TestASnapshotOfAnEarlierReleaseKeepsTheUsersTLDAllow(t *testing.T) {
	type earlierHeader struct { // the header's fields before issue #4806 that this file needs
		BuiltinLogFlag string
		PSL            [6][]string
	}
	var b bytes.Buffer
	b.WriteString("pfbDNSBL")
	binary.Write(&b, binary.BigEndian, uint32(1))
	hdr := earlierHeader{BuiltinLogFlag: "1", PSL: [6][]string{{"com", "org", "io"}, nil, nil, {"github.io"}, nil, nil}}
	if err := gob.NewEncoder(&b).Encode(hdr); err != nil {
		t.Fatal(err)
	}
	sum := xxh3.Hash128(b.Bytes()).Bytes()
	b.Write(sum[:])
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	dns, policy := tldAllowSaved(map[string]any{"pslAllowPrivate": true}, "com")

	f := openOn(t, path, dns, policy)

	if parts := f.Degraded(); len(parts) != 0 {
		t.Errorf("Degraded = %+v, want the earlier release's snapshot served", parts)
	}
	if !blockedBy(t, f, "example.org") || !forwards(t, f, "example.com") || !forwards(t, f, "x.github.io") {
		t.Errorf("example.org answers %v, example.com %v, x.github.io %v; want only example.org blocked", answers(t, f, "example.org"),
			answers(t, f, "example.com"), answers(t, f, "x.github.io"))
	}
}
