// Issue #6885: single-file streamed v4 snapshot, mmap-go backing, background XXH3-128 verification, and ref-counted unmap.
package decider

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

type failAfterWriter struct {
	limit int
	wrote int
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.wrote >= w.limit {
		return 0, errors.New("injected write error")
	}
	if w.wrote+len(p) > w.limit {
		n := w.limit - w.wrote
		w.wrote += n
		return n, errors.New("injected short write error")
	}
	w.wrote += len(p)
	return len(p), nil
}

func TestV4SnapshotLayoutFooterAndParity(t *testing.T) {
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")

	baseSet := dnsbl.Set{
		BuiltinLogFlag: "1",
		Top1mEnabled:   true,
		Top1m:          []string{"top.example"},
		PSL:            smallSet().PSL,
		Feeds: []dnsbl.Feed{
			{
				Name:       "Base",
				Group:      "DNSBL_Base",
				Mode:       "deny",
				Provenance: "feed",
				LogFlag:    "1",
				Top1m:      true,
				Rows: []string{
					"exact.example",
					"||wild.example^",
					"@@||allow.wild.example^",
					"||da.example^$denyallow=ok.da.example",
					"top.example",
				},
			},
		},
	}
	layer := layerOf("p.one", nil, nil)
	layer.Set = dnsbl.Set{
		BuiltinLogFlag: "1",
		PSL:            smallSet().PSL,
		Feeds: []dnsbl.Feed{
			{
				Name:       "Policy",
				Group:      "DNSBL_Policy",
				Mode:       "deny",
				Provenance: "feed",
				LogFlag:    "1",
				Rows:       []string{"policy-only.example"},
			},
		},
	}
	if _, err := WriteSnapshot(path, baseSet, dns, policy, Policies{Clients: []byte("{}"), Layers: []Layer{layer}}); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const footerSize = 16
	const digestSize = 16
	if len(raw) < int(snapshotHead)+footerSize+digestSize {
		t.Fatalf("snapshot too small: %d bytes", len(raw))
	}
	if got := string(raw[:len(snapshotMagic)]); got != snapshotMagic {
		t.Fatalf("magic = %q, want %q", got, snapshotMagic)
	}
	if got := binary.BigEndian.Uint32(raw[len(snapshotMagic):]); got != 4 {
		t.Fatalf("version = %d, want 4", got)
	}
	footerStart := len(raw) - digestSize - footerSize
	metaOffset := binary.BigEndian.Uint64(raw[footerStart : footerStart+8])
	metaLength := binary.BigEndian.Uint64(raw[footerStart+8 : footerStart+16])
	if metaOffset <= uint64(snapshotHead) {
		t.Fatalf("metaOffset = %d, want > %d (Vellum indexes streamed before metadata)", metaOffset, snapshotHead)
	}
	if metaLength == 0 || metaOffset+metaLength != uint64(footerStart) {
		t.Fatalf("footer (offset=%d, length=%d) does not end at footerStart=%d", metaOffset, metaLength, footerStart)
	}
	if err := CheckSnapshot(path); err != nil {
		t.Fatalf("CheckSnapshot: %v", err)
	}

	f := openOK(t, Options{
		StatsDir: t.TempDir(),
		LogDir:   t.TempDir(),
		Snapshot: path,
		DNS:      dns,
		Policy:   policy,
		PoliciesOf: func(_ []byte, client netip.Addr) []string {
			if client == netip.MustParseAddr("192.0.2.99") {
				return []string{"p.one"}
			}
			return nil
		},
	})
	if rcode, asked := rcodeFor(t, f, "192.0.2.99", "policy-only.example"); rcode != dnsmessage.RCodeSuccess || asked {
		t.Errorf("policy client got rcode=%v asked=%t for policy-only.example, want blocked", rcode, asked)
	}
	if rcode, asked := rcodeFor(t, f, "192.0.2.7", "policy-only.example"); rcode != dnsmessage.RCodeSuccess || !asked {
		t.Errorf("baseline client got rcode=%v asked=%t for policy-only.example, want forwarded", rcode, asked)
	}
}

func TestV4SnapshotParityAndWriteErrors(t *testing.T) {
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")

	baseSet := dnsbl.Set{
		BuiltinLogFlag: "1",
		Top1mEnabled:   true,
		Top1m:          []string{"top.example"},
		PSL:            smallSet().PSL,
		Feeds: []dnsbl.Feed{
			{
				Name:       "Base",
				Group:      "DNSBL_Base",
				Mode:       "deny",
				Provenance: "feed",
				LogFlag:    "1",
				Top1m:      true,
				Rows: []string{
					"exact.example",
					"||wild.example^",
					"@@||allow.wild.example^",
					"||da.example^$denyallow=ok.da.example",
					"top.example",
				},
			},
		},
	}
	if _, err := WriteSnapshot(path, baseSet, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(raw[len(snapshotMagic):]); got != 4 {
		t.Fatalf("version = %d, want 4", got)
	}

	f := openOn(t, path, dns, policy)
	for _, tc := range []struct {
		name  string
		block bool
	}{
		{"exact.example", true},
		{"sub.wild.example", true},
		{"allow.wild.example", false},
		{"da.example", true},
		{"sub.da.example", true},
		{"ok.da.example", false},
		{"top.example", false},
		{"other.example", false},
	} {
		if got := blockedBy(t, f, tc.name); got != tc.block {
			t.Errorf("%s blocked = %t, want %t", tc.name, got, tc.block)
		}
	}

	// Verify encodeSnapshot surfaces write errors at every stage (header, Vellum stream, metadata, footer, digest).
	setObj, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotFromSet(baseSet, setObj)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []int{0, 4, int(snapshotHead), int(snapshotHead) + 16, len(raw) - 32, len(raw) - 8, len(raw) - 1} {
		if err := encodeSnapshot(&failAfterWriter{limit: cut}, snap); err == nil {
			t.Errorf("encodeSnapshot with write failure at byte %d returned nil, want error", cut)
		}
	}
}

func TestV4BackgroundDigestFailureFallsBackToPreviousAndServfail(t *testing.T) {
	t.Run("falls back to previous", func(t *testing.T) {
		path := twoGenerations(t)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint32(raw[len(snapshotMagic):]); got != 4 {
			t.Fatalf("version = %d, want 4", got)
		}
		// Flip a digest trailer byte so open succeeds immediately and background XXH3-128 verification catches it.
		raw[len(raw)-1] ^= 0xff
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		pub := make(chan struct{}, 16)
		dns, policy := coretest.Settings()
		f := openOK(t, Options{
			StatsDir:  t.TempDir(),
			LogDir:    t.TempDir(),
			Snapshot:  path,
			DNS:       dns,
			Policy:    policy,
			Published: func() { pub <- struct{}{} },
		})

		// Wait for the initial open publish (#1) and the background digest fallback publish (#2).
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		for i := range 2 {
			select {
			case <-pub:
			case <-deadline.C:
				t.Fatalf("timed out waiting for publish #%d (background digest fallback)", i+1)
			}
		}

		if !blockedBy(t, f, "first.example") || blockedBy(t, f, "second.example") {
			t.Fatalf("after background digest fallback: first=%t second=%t, want true/false",
				blockedBy(t, f, "first.example"), blockedBy(t, f, "second.example"))
		}
		if st := f.DNSBL(); st.SnapshotServed || st.Problem == "" {
			t.Errorf("DNSBL status after fallback: SnapshotServed=%t Problem=%q, want false and non-empty",
				st.SnapshotServed, st.Problem)
		}
	})

	t.Run("falls back to SERVFAIL when previous is also damaged", func(t *testing.T) {
		path := twoGenerations(t)
		for _, p := range []string{path, path + previousSuffix} {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := binary.BigEndian.Uint32(raw[len(snapshotMagic):]); got != 4 {
				t.Fatalf("version = %d, want 4", got)
			}
			raw[len(raw)-1] ^= 0xff
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		pub := make(chan struct{}, 16)
		dns, policy := coretest.Settings()
		f := openOK(t, Options{
			StatsDir:  t.TempDir(),
			LogDir:    t.TempDir(),
			Snapshot:  path,
			DNS:       dns,
			Policy:    policy,
			Published: func() { pub <- struct{}{} },
		})

		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		for i := range 2 {
			select {
			case <-pub:
			case <-deadline.C:
				t.Fatalf("timed out waiting for publish #%d (SERVFAIL fallback)", i+1)
			}
		}

		if rcode, asked := rcodeFor(t, f, "192.0.2.7", "other.example"); rcode != dnsmessage.RCodeServerFailure || asked {
			t.Errorf("client got %v (asked=%t), want SERVFAIL without upstream query", rcode, asked)
		}
		if rcode, asked := rcodeFor(t, f, "127.0.0.1", "feeds.example"); rcode != dnsmessage.RCodeSuccess || !asked {
			t.Errorf("loopback got %v (asked=%t), want NOERROR forwarded", rcode, asked)
		}
	})
}

func procMapsCount(t *testing.T, path string) (live, deleted int) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatalf("read /proc/self/maps: %v", err)
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		s := string(line)
		if !strings.Contains(s, path) {
			continue
		}
		if strings.HasSuffix(s, " (deleted)") {
			deleted++
		} else {
			live++
		}
	}
	return live, deleted
}

func TestV4RefCountedUnmapSurvivesOverlaySwapsAndReleasesOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "first.example")
	dns, policy := coretest.Settings()
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			f.Close()
		}
	})

	if runtime.GOOS == "linux" {
		if live, _ := procMapsCount(t, path); live == 0 {
			t.Fatalf("expected %s to be mmap-backed in /proc/self/maps after Open", path)
		}
	}

	// Multiple overlay swaps via compose() must NOT unmap the shared base.
	if err := f.SetSettings(dns, policy); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "unlock.example"}})
	f.SetUnlocks(nil)

	if runtime.GOOS == "linux" {
		if live, _ := procMapsCount(t, path); live == 0 {
			t.Fatalf("mapping of %s was dropped across overlay swaps", path)
		}
	}
	if !blockedBy(t, f, "first.example") {
		t.Fatal("first.example not blocked after overlay swaps")
	}

	// Reload with a new file (new inode) must release the old mapping and map the new one.
	writeBlocking(t, path, "second.example")
	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !blockedBy(t, f, "second.example") || blockedBy(t, f, "first.example") {
		t.Fatal("Reload did not switch to second.example")
	}
	if runtime.GOOS == "linux" {
		if live, deleted := procMapsCount(t, path); live == 0 || deleted != 0 {
			t.Errorf("after Reload: live=%d deleted=%d mappings for %s, want live>=1 deleted=0", live, deleted, path)
		}
	}

	// Close must release the last reference and unmap cleanly.
	f.Close()
	closed = true
	if runtime.GOOS == "linux" {
		if live, deleted := procMapsCount(t, path); live != 0 || deleted != 0 {
			t.Errorf("after Close: live=%d deleted=%d mappings for %s, want 0/0", live, deleted, path)
		}
	}
}
