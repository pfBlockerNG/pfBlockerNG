// Issue #6885: single-file streamed v4 snapshot, mmap-go backing, synchronous metadata digest,
// background file-read XXH3-128 verification, .loading persistence, and ref-counted unmap.
package decider

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

func v4TestSet() dnsbl.Set {
	return dnsbl.Set{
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
}

func TestV4SnapshotLayoutFooterAndParity(t *testing.T) {
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")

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
	if _, err := WriteSnapshot(path, v4TestSet(), dns, policy, Policies{Clients: []byte("{}"), Layers: []Layer{layer}}); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(raw)) < snapshotMinSize {
		t.Fatalf("snapshot too small: %d bytes", len(raw))
	}
	if got := string(raw[:len(snapshotMagic)]); got != snapshotMagic {
		t.Fatalf("magic = %q, want %q", got, snapshotMagic)
	}
	if got := binary.BigEndian.Uint32(raw[len(snapshotMagic):]); got != 4 {
		t.Fatalf("version = %d, want 4", got)
	}
	footerStart := len(raw) - int(snapshotDigestSize) - int(snapshotFooterSize)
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

	baseSet := v4TestSet()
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

	// Verify encodeSnapshotLen surfaces write errors at every stage (header, Vellum stream, metadata, footer, digest).
	setObj, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotFromSet(baseSet, setObj)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []int{0, 4, int(snapshotHead), int(snapshotHead) + 16, len(raw) - 48, len(raw) - 20, len(raw) - 8, len(raw) - 1} {
		if _, err := encodeSnapshotLen(&failAfterWriter{limit: cut}, snap); err == nil {
			t.Errorf("encodeSnapshotLen with write failure at byte %d returned nil, want error", cut)
		}
	}
}

func TestV4MetadataBitFlipRejectedSynchronously(t *testing.T) {
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if _, err := WriteSnapshot(path, v4TestSet(), dns, policy); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	footerStart := len(raw) - int(snapshotDigestSize) - int(snapshotFooterSize)
	metaOffset := int(binary.BigEndian.Uint64(raw[footerStart : footerStart+8]))
	badPath := filepath.Join(t.TempDir(), "bad.snapshot")
	// Every byte in [metaOffset .. footerStart+snapshotFooterSize) is covered by the synchronous metadata digest.
	for at := metaOffset; at < footerStart+int(snapshotFooterSize); at++ {
		mut := bytes.Clone(raw)
		mut[at] ^= 0x01
		if err := os.WriteFile(badPath, mut, 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := loadSnapshotFile(badPath); err == nil || s != nil {
			if s != nil {
				s.backing.release()
			}
			t.Fatalf("loadSnapshotFile accepted metadata/footer bit flip at byte %d", at)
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
		f.Close()

		// Persisted .loading mark must prevent a restart from opening the abandoned snapshot again,
		// reporting the actual fault/digest reason rather than claiming Core crashed twice.
		_, err = loadCounted(path)
		if err == nil {
			t.Fatal("loadCounted reopened an abandoned snapshot after restart; want persistent .loading refusal")
		}
		if !strings.Contains(err.Error(), "digest mismatch") || strings.Contains(err.Error(), "Core ended") {
			t.Errorf("loadCounted error = %q, want digest mismatch reason without Core-ended crash claim", err.Error())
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

func TestV4ReloadBackgroundDigestFailureFallsBackToPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "first.example")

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
	<-pub // initial open
	f.module.verifyWG.Wait()

	// Write gen 2 (which hard-links gen 1 to .previous), then corrupt gen 2's digest trailer.
	writeBlocking(t, path, "second.example")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	// Expect publish for Reload + publish for background digest fallback to .previous.
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for i := range 2 {
		select {
		case <-pub:
		case <-deadline.C:
			t.Fatalf("timed out waiting for Reload publish #%d", i+1)
		}
	}
	if !blockedBy(t, f, "first.example") || blockedBy(t, f, "second.example") {
		t.Fatalf("after Reload background fallback: first=%t second=%t, want true/false",
			blockedBy(t, f, "first.example"), blockedBy(t, f, "second.example"))
	}
	if st := f.DNSBL(); st.SnapshotServed || st.Problem == "" {
		t.Errorf("DNSBL status after Reload fallback: SnapshotServed=%t Problem=%q, want false and non-empty",
			st.SnapshotServed, st.Problem)
	}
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

	f.Close()
	closed = true
	if runtime.GOOS == "linux" {
		if live, deleted := procMapsCount(t, path); live != 0 || deleted != 0 {
			t.Errorf("after Close: live=%d deleted=%d mappings for %s, want 0/0", live, deleted, path)
		}
	}
}

func TestV4PostCloseGroupPolicyResolveAndReloadNoFaultNoLeak(t *testing.T) {
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	layer := layerOf("p.one", nil, nil)
	layer.Set = dnsbl.Set{
		BuiltinLogFlag: "1",
		PSL:            smallSet().PSL,
		Feeds: []dnsbl.Feed{{
			Name:       "Policy",
			Group:      "DNSBL_Policy",
			Mode:       "deny",
			Provenance: "feed",
			LogFlag:    "1",
			Rows:       []string{"policy-only.example"},
		}},
	}
	if _, err := WriteSnapshot(path, v4TestSet(), dns, policy, Policies{Clients: []byte("{}"), Layers: []Layer{layer}}); err != nil {
		t.Fatal(err)
	}
	f, err := Open(Options{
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
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	// Late Resolve for a Group Policy client after Close must NOT fault on unmapped mmap memory.
	rcode, _ := rcodeFor(t, f, "192.0.2.99", "policy-only.example")
	if rcode != dnsmessage.RCodeSuccess {
		t.Errorf("post-Close Resolve for policy client got %v, want NOERROR without fault", rcode)
	}
	// Late Reload after Close must return closing error and leave 0 mappings.
	if err := f.Reload(nil); err == nil {
		t.Error("Reload after Close returned nil, want closing error")
	}
	if runtime.GOOS == "linux" {
		if live, deleted := procMapsCount(t, path); live != 0 || deleted != 0 {
			t.Errorf("after post-Close Reload: live=%d deleted=%d mappings, want 0/0", live, deleted)
		}
	}
}

func TestV4ConcurrentReloadSetUnlocksAndResolveUnderRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "gen0.example")
	dns, policy := coretest.Settings()
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy, RowsOnly: true})
	if err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var bad atomic.Int64
	var wg sync.WaitGroup
	fwd := func(w []byte) []byte {
		r := append([]byte(nil), w...)
		r[2] |= 0x80
		return r
	}
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			q := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: uint16(id + 1), RecursionDesired: true},
				Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(fmt.Sprintf("clean%d.ok.example.", id)), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			}
			wire, _ := q.Pack()
			for !stop.Load() {
				rep := f.Resolve(wire, "192.0.2.7", fwd, "UDP", "192.0.2.53", "")
				var msg dnsmessage.Message
				if err := msg.Unpack(rep); err != nil || msg.RCode != dnsmessage.RCodeSuccess {
					bad.Add(1)
				}
			}
		}(g)
	}

	for round := 1; round <= 10; round++ {
		writeBlocking(t, path, fmt.Sprintf("gen%d.example", round))
		if err := f.Reload(nil); err != nil {
			t.Errorf("Reload round %d: %v", round, err)
		}
		f.SetUnlocks([]dnsbl.Unlock{{Domain: fmt.Sprintf("u%d.example", round)}})
		if err := f.SetSettings(dns, policy); err != nil {
			t.Errorf("SetSettings round %d: %v", round, err)
		}
	}
	stop.Store(true)
	wg.Wait()
	f.Close()

	if n := bad.Load(); n != 0 {
		t.Errorf("concurrent Resolve had %d bad replies, want 0", n)
	}
	if runtime.GOOS == "linux" {
		if live, deleted := procMapsCount(t, path); live != 0 || deleted != 0 {
			t.Errorf("after concurrent stress + Close: live=%d deleted=%d mappings, want 0/0", live, deleted)
		}
	}
}

func TestV4MarkUnusableDoesNotPoisonNewerRenamedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "first.example")
	dns, policy := coretest.Settings()
	f := openOn(t, path, dns, policy)
	f.module.verifyWG.Wait()

	// An Update atomically renames a new good snapshot into place before Core reloads.
	writeBlocking(t, path, "second.example")
	if err := CheckSnapshot(path); err != nil {
		t.Fatalf("new snapshot failed CheckSnapshot: %v", err)
	}

	// While Core still holds the old mapped base, a fault/digest failure on the old base must NOT poison the new path.
	f.module.leaveFaultySnapshot(f.module.overlay.base.backing, errors.New("digest mismatch"))

	if err := f.Reload(nil); err != nil {
		t.Fatalf("Reload of newer good snapshot failed after old base faulted: %v", err)
	}
	if !blockedBy(t, f, "second.example") {
		t.Error("second.example not blocked after Reload")
	}
}

func TestV4FailedReloadDuringBackgroundCheckKeepsVerifyingKeptBase(t *testing.T) {
	path := twoGenerations(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	pub := make(chan struct{}, 16)
	dns, policy := coretest.Settings()
	// Open on a clean file first, then deterministically install the unverified corrupt gen 2 with an in-flight verifyCancel.
	goodPath := filepath.Join(t.TempDir(), "good.snapshot")
	writeBlocking(t, goodPath, "seed.example")
	f := openOK(t, Options{
		StatsDir:  t.TempDir(),
		LogDir:    t.TempDir(),
		Snapshot:  goodPath,
		DNS:       dns,
		Policy:    policy,
		Published: func() { pub <- struct{}{} },
	})
	<-pub // initial open
	f.module.verifyWG.Wait()

	corrupt, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatalf("loadSnapshotFile(corrupt): %v", err)
	}
	o := &f.module.overlay
	o.mu.Lock()
	o.path = path
	o.setBase(corrupt)
	o.verifyCancel = func() {} // simulate background verification still in progress
	f.module.swap(o, true)
	o.mu.Unlock()
	<-pub // corrupt gen 2 installed

	// Replace path with a broken file so Reload fails and keeps the unverified corrupt gen 2 base.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("pfbDNSBL damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(nil); err == nil {
		t.Fatal("Reload of damaged file returned nil, want error")
	}
	<-pub // Reload's overlay swap (keeping corrupt base)

	// Background verification must restart for the kept unverified base and fall back to .previous (first.example).
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	select {
	case <-pub:
	case <-deadline.C:
		t.Fatal("timed out waiting for restarted background verification fallback on kept base")
	}
	if !blockedBy(t, f, "first.example") || blockedBy(t, f, "second.example") {
		t.Fatalf("after restarted verification fallback: first=%t second=%t, want true/false",
			blockedBy(t, f, "first.example"), blockedBy(t, f, "second.example"))
	}
}
