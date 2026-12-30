// The DNSBL snapshot before the current one (issue #4986): the worker keeps it when it writes a new one, and a decider that opens serves it
// when the current one does not load, or ended Core twice while it loaded. With neither, clients get SERVFAIL (snapshot.refuse).
package decider

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"

	"github.com/zeebo/xxh3"
)

const (
	previousSuffix = ".previous"
	loadingSuffix  = ".loading" // counts the loads of the file beside it that never ended
	maxUnended     = 2          // one can be a power cut
)

// keepPrevious gives the file at path the previous one's name too, unless it does not verify or ended Core: it never replaces a good one.
func keepPrevious(path string) error {
	if n, _, err := unended(path); err != nil || n >= maxUnended || CheckSnapshot(path) != nil {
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

// CheckSnapshot checks the magic, the version and the digest of the file at path without building its tables. A file that ended Core passes:
// a quarter hour that built it again would have it end Core again.
func CheckSnapshot(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	head := binary.BigEndian.AppendUint32([]byte(snapshotMagic), snapshotVersion)
	h := xxh3.New128()
	r := bufio.NewReaderSize(f, 1<<20)
	got := make([]byte, len(head))
	if _, err := io.ReadFull(r, got); err != nil {
		return err
	}
	if !bytes.Equal(got, head) {
		return errors.New("not a DNSBL snapshot of this version")
	}
	h.Write(got)
	if _, err := io.CopyN(h, r, info.Size()-int64(len(head))-16); err != nil {
		return err
	}
	sum := make([]byte, 16)
	if _, err := io.ReadFull(r, sum); err != nil {
		return err
	}
	if want := h.Sum128().Bytes(); !bytes.Equal(sum, want[:]) {
		return errors.New("digest mismatch")
	}
	return nil
}

// unended is how many loads of the file at path in a row never ended, and what tells the file from another one.
func unended(path string) (n int, id string, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, "", err
	}
	id = fmt.Sprintf("%d %d", info.Size(), info.ModTime().UnixNano())
	if b, err := os.ReadFile(path + loadingSuffix); err == nil {
		if count, rest, _ := bytes.Cut(b, []byte(" ")); string(rest) == id {
			fmt.Sscan(string(count), &n)
		}
	}
	return n, id, nil
}

// loading holds the paths this process loads now. The load of a boot that was given up runs on beside that of the next boot, and is no
// load that never ended.
var loading sync.Map

// loadCounted is loadSnapshot of the file at path. It refuses a file whose last maxUnended loads never ended.
func loadCounted(path string) (*snapshot, error) {
	if _, other := loading.LoadOrStore(path, true); !other {
		defer loading.Delete(path)
		n, id, err := unended(path)
		if err != nil {
			return nil, fmt.Errorf("DNSBL snapshot %s: %w", path, err)
		}
		if n >= maxUnended {
			return nil, fmt.Errorf("DNSBL snapshot %s: Core ended %d times while it loaded it", path, n)
		}
		// without the mark a crash is not counted, which is no reason to go without the DNSBL
		_ = os.WriteFile(path+loadingSuffix, fmt.Appendf(nil, "%d %s", n+1, id), 0o600)
	}
	s, err := loadSnapshot(path)
	_ = os.Remove(path + loadingSuffix)
	return s, err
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
		before.stale = "The previous DNSBL snapshot is served until the next Update: " + err.Error()
		o.base = before
		o.logf("%s", before.stale)
		return nil
	}
	// no file at all is a box before its first Update, which needs DNS and never blocked anything
	if o.base.refuse = o.base.refuse || !errors.Is(err, fs.ErrNotExist) || !errors.Is(perr, fs.ErrNotExist); !o.base.refuse {
		o.base.dnsblUnbuilt = "No DNSBL snapshot -- DNSBL not loaded: " + err.Error()
		return err
	}
	o.base.dnsblUnbuilt = "No DNSBL snapshot -- " + refused + err.Error() + "; the previous one: " + perr.Error()
	o.logf("%s", o.base.dnsblUnbuilt)
	return err
}

// refused starts the reason of a base that has clients refused (snapshot.refuse).
const refused = "clients get SERVFAIL until the next Update: "

// problem is why s is not what the last Update built, while clients notice; "" when it is, or before the first Update.
func (s *snapshot) problem() string {
	if s.refuse {
		return s.dnsblUnbuilt
	}
	return s.stale
}
