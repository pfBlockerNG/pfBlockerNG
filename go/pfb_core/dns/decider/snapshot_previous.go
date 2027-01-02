// The DNSBL snapshot before the current one (issue #4986): the worker keeps it when it writes a new one, and a decider that opens serves it
// when the current one does not load, or ended Core twice while it loaded. With neither, clients get SERVFAIL (snapshot.refuse).
package decider

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
)

const (
	previousSuffix     = ".previous"
	loadingSuffix      = ".loading" // counts the loads of the file beside it that never ended
	unusableMarkPrefix = "unusable" // marks a file abandoned for digest mismatch or mapped-page read fault
	maxUnended         = 2          // one can be a power cut
)

// keepPrevious gives the file at path the previous one's name too, unless it does not verify, ended Core, or was marked unusable: it never replaces a good one.
func keepPrevious(path string) error {
	if n, unusable, _, err := loadingMark(path); err != nil || n >= maxUnended || unusable != "" || CheckSnapshot(path) != nil {
		return nil
	}
	link := path + previousSuffix + ".tmp"
	if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Link(path, link); err != nil {
		return err
	}
	return os.Rename(link, path+previousSuffix)
}

// RemoveSnapshot deletes the snapshot at path and what was kept beside it: DNSBL is off.
func RemoveSnapshot(path string) (err error) {
	for _, suffix := range []string{"", ".tmp", previousSuffix, previousSuffix + ".tmp", loadingSuffix, previousSuffix + loadingSuffix} {
		if rerr := os.Remove(path + suffix); !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}
	return err
}

// CheckSnapshot checks the magic, the version and the digest of the file at path without opening its tables. A file that ended Core passes:
// a quarter hour that built it again would have it end Core again.
func CheckSnapshot(path string) error { return verify(path, nil, snapshotVersion) }

func snapshotFileID(info os.FileInfo) string {
	return fmt.Sprintf("%d %d", info.Size(), info.ModTime().UnixNano())
}

// loadingMark reports the crash count and any fault/digest unusable reason recorded in path.loading for the current file at path.
func loadingMark(path string) (n int, unusableReason, id string, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, "", "", err
	}
	id = snapshotFileID(info)
	if b, err := os.ReadFile(path + loadingSuffix); err == nil {
		if tag, rest, ok := bytes.Cut(b, []byte(" ")); ok {
			if string(tag) == unusableMarkPrefix {
				if after, match := strings.CutPrefix(string(rest), id); match && (after == "" || after[0] == ' ') {
					reason := strings.TrimSpace(after)
					if reason == "" {
						reason = "abandoned after verification or read failure"
					}
					return 0, reason, id, nil
				}
			} else if string(rest) == id {
				fmt.Sscan(string(tag), &n)
			}
		}
	}
	return n, "", id, nil
}

// loading holds the paths this process loads now. The load of a boot that was given up runs on beside that of the next boot, and is no
// load that never ended.
var loading sync.Map

// loadCounted is loadSnapshot of the file at path. It refuses a file marked unusable or whose last maxUnended loads never ended.
// For a mapped snapshot (s.backing != nil), path.loading remains in place until background digest verification finishes
// (clearLoadingMark) or StopLoading runs on clean shutdown, so a crash during verification is counted on restart.
func loadCounted(path string) (*snapshot, error) {
	marked := false
	if _, other := loading.LoadOrStore(path, true); !other {
		marked = true
		n, unusableReason, id, err := loadingMark(path)
		if err != nil {
			loading.Delete(path)
			return nil, fmt.Errorf("DNSBL snapshot %s: %w", path, err)
		}
		if unusableReason != "" {
			loading.Delete(path)
			return nil, fmt.Errorf("DNSBL snapshot %s: %s", path, unusableReason)
		}
		if n >= maxUnended {
			loading.Delete(path)
			return nil, fmt.Errorf("DNSBL snapshot %s: Core ended %d times while it loaded it", path, n)
		}
		// without the mark a crash is not counted, which is no reason to go without the DNSBL
		_ = os.WriteFile(path+loadingSuffix, fmt.Appendf(nil, "%d %s", n+1, id), 0o600)
	}
	defer func() {
		if r := recover(); r != nil {
			if marked {
				loading.Delete(path)
			}
			panic(r)
		}
	}()
	s, err := loadSnapshot(path)
	if err != nil || s == nil || s.backing == nil {
		if marked {
			loading.Delete(path)
		}
		_ = os.Remove(path + loadingSuffix)
	}
	return s, err
}

// clearLoadingMark removes path.loading once background verification finishes cleanly or is cancelled by shutdown/reload.
func clearLoadingMark(path string) {
	if path == "" {
		return
	}
	loading.Delete(path)
	_ = os.Remove(path + loadingSuffix)
}

// markSnapshotUnusable persists the fault/digest reason in b.path.loading only if b.path still names the same file as b.file,
// so a fault in a superseded mapped file never poisons a newer snapshot atomically renamed into place.
func markSnapshotUnusable(b *snapshotBacking, cause error) {
	if b == nil || b.path == "" || b.file == nil {
		return
	}
	loading.Delete(b.path)
	bInfo, err := b.file.Stat()
	if err != nil {
		return
	}
	pInfo, err := os.Stat(b.path)
	if err != nil || !os.SameFile(bInfo, pInfo) {
		return
	}
	reason := "abandoned after verification or read failure"
	if cause != nil && cause.Error() != "" {
		reason = strings.ReplaceAll(cause.Error(), "\n", " ")
	}
	_ = os.WriteFile(b.path+loadingSuffix, fmt.Appendf(nil, "%s %s %s", unusableMarkPrefix, snapshotFileID(bInfo), reason), 0o600)
}

// StopLoading is called as Core stops: a load that the stop cuts short is no load that ended Core.
func StopLoading() {
	loading.Range(func(path, _ any) bool {
		_ = os.Remove(path.(string) + loadingSuffix)
		return true
	})
}

// openBase loads what a decider that has loaded nothing yet serves: the current snapshot, else the previous one. The error, nil once either
// loads, is the current one's.
func (m *pfbUnbound) openBase(o *overlay) error {
	err := m.loadBase(o)
	if err == nil {
		return nil
	}
	before, perr := loadCounted(o.path + previousSuffix)
	if perr == nil {
		before.stale = snapshotPrevious.With(err.Error())
		o.setBase(before)
		o.logf("%s", before.stale.Message)
		return nil
	}
	// no file at all is a box before its first Update, which needs DNS and never blocked anything
	if o.base.refuse = o.base.refuse || !errors.Is(err, fs.ErrNotExist) || !errors.Is(perr, fs.ErrNotExist); !o.base.refuse {
		o.base.dnsblUnbuilt = snapshotMissing.With(err.Error())
		return err
	}
	o.base.dnsblUnbuilt = snapshotUnusable.With(err.Error(), perr.Error())
	o.logf("%s", o.base.dnsblUnbuilt.Message)
	return err
}

// problem is why s is not what the last Update built, while clients notice; "" when it is, or before the first Update.
func (s *snapshot) problem() string {
	switch {
	case s.refuse:
		return s.dnsblUnbuilt.Message
	case s.stale != nil:
		return s.stale.Message
	}
	return ""
}
