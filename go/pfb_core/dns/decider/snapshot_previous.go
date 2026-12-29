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

	"github.com/zeebo/xxh3"
)

const (
	previousSuffix = ".previous"
	loadingSuffix  = ".loading" // counts the loads of the current file that never ended
	maxUnended     = 2          // one can be a stop of Core or a power cut
)

// keepPrevious gives the file at path the previous one's name too, unless it does not verify: a damaged file never replaces a good one.
func keepPrevious(path string) error {
	if CheckSnapshot(path) != nil {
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
	for _, suffix := range []string{"", ".tmp", previousSuffix, previousSuffix + ".tmp", loadingSuffix} {
		if rerr := os.Remove(path + suffix); !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}
	return err
}

// CheckSnapshot checks the magic, the version and the digest of the file at path without building its tables.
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

// loadCounted is loadSnapshot of the current file at path. It refuses a file whose last maxUnended loads never ended.
func loadCounted(path string) (*snapshot, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("DNSBL snapshot %s: %w", path, err)
	}
	id := fmt.Sprintf("%d %d", info.Size(), info.ModTime().UnixNano())
	var unended int
	if b, err := os.ReadFile(path + loadingSuffix); err == nil {
		if n, rest, _ := bytes.Cut(b, []byte(" ")); string(rest) == id {
			fmt.Sscan(string(n), &unended)
		}
	}
	if unended >= maxUnended {
		return nil, fmt.Errorf("DNSBL snapshot %s: Core ended %d times while it loaded it", path, unended)
	}
	// without the mark a crash is not counted, which is no reason to go without the DNSBL
	_ = os.WriteFile(path+loadingSuffix, fmt.Appendf(nil, "%d %s", unended+1, id), 0o600)
	s, err := loadSnapshot(path)
	_ = os.Remove(path + loadingSuffix)
	return s, err
}

// openBase loads what a decider that opens serves: the current snapshot, else the previous one. The error, nil once either loads, is the
// current one's.
func (m *pfbUnbound) openBase(o *overlay) error {
	err := m.loadBase(o)
	if err == nil {
		return nil
	}
	before, perr := loadSnapshot(o.path + previousSuffix)
	if perr == nil {
		before.stale = "The previous DNSBL snapshot is served until the next Update: " + err.Error()
		o.base = before
		o.logf("%s", before.stale)
		return nil
	}
	// no file at all is a box before its first Update, which needs DNS and never blocked anything
	if o.base.refuse = !errors.Is(err, fs.ErrNotExist) || !errors.Is(perr, fs.ErrNotExist); !o.base.refuse {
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
