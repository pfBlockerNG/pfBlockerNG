// issue #4828: a saved change to IDN Blocking or CNAME Validation waits for the next Update, as TLD Allow does
// (snapshot_tld_allow_test.go): the answers follow the values the snapshot served was built with.
package decider

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"os"
	"path/filepath"
	"testing"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

const (
	idnMalicious  = "xn--pple-43d.com" // Latin with a Cyrillic homoglyph
	idnSuspicious = "xn--bnk-1ce.com"  // mixed scripts with no homoglyph
)

func saveSettings(t *testing.T, f *Frontend, dns, policy map[string]any) {
	t.Helper()
	if err := f.SetSettings(dns, policy); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
}

// Scenario: a snapshot is built with one value of a setting. When the other value is saved, then no answer changes: not at the
// settings notice, not at a temporary unlock, not when the same file is loaded again, not in a Core started after the save. When
// the next Update builds with the saved value, then the answer changes, in the Core that runs and in one started later.
func TestASavedIDNOrCNAMEChangeWaitsForTheNextUpdate(t *testing.T) {
	confusable := func(name string, on bool) map[string]any { return map[string]any{"idnMode": "confusable", name: on} }
	ads := []dnsbl.Feed{{Name: "Ads", Group: "DNSBL_G", LogFlag: "1", Rows: []string{"ads.org"}}}
	for _, c := range []struct {
		name         string
		feeds        []dnsbl.Feed // none: IDN Blocking alone blocks
		built, saved map[string]any
		query        string
		blocked      bool // by the snapshot built first; the next build answers the opposite
	}{
		{name: "IDN Blocking always to off", built: map[string]any{"idnMode": "on"}, query: "xn--mnchen-3ya.com", blocked: true},
		{name: "IDN Blocking off to always", saved: map[string]any{"idnMode": "on"}, query: "xn--mnchen-3ya.com"},
		{name: "IDN Blocking confusable to off", built: map[string]any{"idnMode": "confusable"}, query: idnMalicious, blocked: true},
		{name: "IDN Blocking off to confusable", saved: map[string]any{"idnMode": "confusable"}, query: idnMalicious},
		{name: "malicious names on to off", built: confusable("idnBlockMalicious", true), saved: confusable("idnBlockMalicious", false),
			query: idnMalicious, blocked: true},
		{name: "malicious names off to on", built: confusable("idnBlockMalicious", false), saved: confusable("idnBlockMalicious", true),
			query: idnMalicious},
		{name: "suspicious names on to off", built: confusable("idnEscalateSuspicious", true),
			saved: confusable("idnEscalateSuspicious", false), query: idnSuspicious, blocked: true},
		{name: "suspicious names off to on", built: confusable("idnEscalateSuspicious", false),
			saved: confusable("idnEscalateSuspicious", true), query: idnSuspicious},
		{name: "CNAME Validation on to off", feeds: ads, built: map[string]any{"cnameValidation": true}, query: "alias.com", blocked: true},
		{name: "CNAME Validation off to on", feeds: ads, saved: map[string]any{"cnameValidation": true}, query: "alias.com"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
			set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: c.feeds}
			dns, policy := tldAllowSaved(c.built)
			if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
				t.Fatalf("WriteSnapshot: %v", err)
			}
			want := func(f *Frontend, when string, blocked bool) {
				t.Helper()
				if blockedBy(t, f, c.query) != blocked || forwards(t, f, c.query) == blocked {
					t.Errorf("%s: %s answers %v, want blocked %t", when, c.query, answers(t, f, c.query), blocked)
				}
			}
			reload := func(f *Frontend) {
				t.Helper()
				if err := f.Reload(nil); err != nil {
					t.Fatalf("Reload: %v", err)
				}
			}
			f := openOn(t, path, dns, policy)
			want(f, "as built", c.blocked)

			dns, policy = tldAllowSaved(c.saved)
			saveSettings(t, f, dns, policy)
			want(f, "after the save", c.blocked)
			f.SetUnlocks([]dnsbl.Unlock{{Domain: "other.example"}})
			want(f, "after a temporary unlock", c.blocked)
			reload(f)
			want(f, "after the same file is loaded again", c.blocked)
			want(openOn(t, path, dns, policy), "in a Core started after the save", c.blocked)

			if _, err := WriteSnapshot(path, set, dns, policy); err != nil {
				t.Fatalf("WriteSnapshot: %v", err)
			}
			reload(f)
			want(f, "after the next Update", !c.blocked)
			want(openOn(t, path, dns, policy), "in a Core started after the next Update", !c.blocked)
		})
	}
}

// With no snapshot loaded there is no build to follow: a saved IDN Blocking blocks nothing until an Update builds one.
func TestASavedIDNBlockingBlocksNothingWhileNoSnapshotLoaded(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, path string, dns map[string]any)
	}{
		{"no snapshot file", func(*testing.T, string, map[string]any) {}},
		{"a damaged snapshot file", func(t *testing.T, path string, _ map[string]any) {
			if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"settings that do not read when Core starts", func(t *testing.T, path string, dns map[string]any) {
			writeBlocking(t, path, "ads.example")
			delete(dns, "decisionCacheMax")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
			dns, policy := tldAllowSaved(nil)
			c.setup(t, path, dns)
			f := openOn(t, path, dns, policy)
			dns, policy = tldAllowSaved(map[string]any{"idnMode": "on"})
			saveSettings(t, f, dns, policy)
			if !forwards(t, f, idnMalicious) {
				t.Errorf("after the save: %s answers %v, want it forwarded", idnMalicious, answers(t, f, idnMalicious))
			}
			if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1"}, dns, policy); err != nil {
				t.Fatalf("WriteSnapshot: %v", err)
			}
			if err := f.Reload(nil); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			if !blockedBy(t, f, idnMalicious) {
				t.Errorf("after the first Update: %s answers %v, want it blocked", idnMalicious, answers(t, f, idnMalicious))
			}
		})
	}
}

// A snapshot of an earlier version does not say which IDN Blocking and CNAME Validation it was built with, and one from before
// issue #4806 not which TLD Allow either: it still loads, and what it lacks is taken from the settings, at a Core start, at a
// save, and when it is loaded by a Core that served none.
func TestASnapshotOfAnEarlierVersionServesTheSettingsItLacks(t *testing.T) {
	type earlierHeader struct {
		BuiltinLogFlag string
		PSL            [6][]string
		TLDAllow       *fileTLDAllow
	}
	for _, c := range []struct {
		name     string
		tldAllow *fileTLDAllow
	}{{"with TLD Allow", &fileTLDAllow{On: true, TLDs: []string{"com"}}}, {"with neither", nil}} {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			b.WriteString("pfbDNSBL")
			binary.Write(&b, binary.BigEndian, uint32(1))
			hdr := earlierHeader{BuiltinLogFlag: "1", PSL: [6][]string{{"com", "org"}}, TLDAllow: c.tldAllow}
			if err := gob.NewEncoder(&b).Encode(hdr); err != nil {
				t.Fatal(err)
			}
			sum := xxh3.Hash128(b.Bytes()).Bytes()
			b.Write(sum[:])
			path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
			on := map[string]any{"idnMode": "on", "cnameValidation": true}
			want := func(f *Frontend, when string, blocked bool) {
				t.Helper()
				// ads.org is blocked by TLD Allow, and so is alias.com when its CNAME target is checked
				for _, name := range []string{idnMalicious, "alias.com"} {
					if blockedBy(t, f, name) != blocked || forwards(t, f, name) == blocked {
						t.Errorf("%s: %s answers %v, want blocked %t", when, name, answers(t, f, name), blocked)
					}
				}
			}

			dns, policy := tldAllowSaved(on, "com")
			running := openOn(t, path, dns, policy)
			want(running, "with no snapshot", false)
			if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := running.Reload(nil); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			want(running, "loaded by a running Core", true)

			f := openOn(t, path, dns, policy)
			if parts := f.Degraded(); len(parts) != 0 {
				t.Errorf("Degraded = %+v, want the earlier version's snapshot served", parts)
			}
			want(f, "at a Core start", true)
			dns, policy = tldAllowSaved(nil, "com")
			saveSettings(t, f, dns, policy)
			want(f, "after both are saved off", false)
		})
	}
}

// IDN Blocking turns DNSBL on by itself, with no list, but not over a DNSBL Control "disable", which each new generation keeps.
func TestAControlDisableHoldsOverIDNBlockingInEachGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := tldAllowSaved(map[string]any{"control": true, "idnMode": "on"})
	if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1"}, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f := openOn(t, path, dns, policy)
	if !blockedBy(t, f, idnMalicious) {
		t.Fatalf("before: %s answers %v, want blocked", idnMalicious, answers(t, f, idnMalicious))
	}
	off := func(when string) {
		t.Helper()
		if !forwards(t, f, idnMalicious) {
			t.Errorf("after %s: %s answers %v, want DNSBL still off", when, idnMalicious, answers(t, f, idnMalicious))
		}
	}
	if ok, msg := ctlApply(f.module, "python_control", "disable"); !ok {
		t.Fatalf("the disable command was refused: %s", msg)
	}
	saveSettings(t, f, dns, policy)
	off("a save")
	f.SetUnlocks(nil)
	off("an unlock change")
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	off("an Update")
}
