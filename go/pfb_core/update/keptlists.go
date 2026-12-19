package update

import (
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// keptLists is a folder of Core's state with a gzip copy of each configured feed's parsed lists, under the list's file
// name (issue #5002). A reboot of a box whose /var is a RAM disk takes the feed folders but not Core's state: until a feed is
// fetched again, its last list is read from here. The feed folder itself is left as it is, so the feed still counts as one
// without a list and the next Update fetches it. "" keeps none.
type keptLists string

func (k keptLists) path(list string) string { return filepath.Join(string(k), filepath.Base(list)) }

// open opens the parsed list at path, or its kept copy when there is no such file; fs.ErrNotExist when there is neither.
func (k keptLists) open(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if k == "" || !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	if f, err = os.Open(k.path(path)); err != nil {
		return nil, err
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{z, f}, nil
}

// read is the whole of what open opens.
func (k keptLists) read(path string) ([]byte, error) {
	f, err := k.open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// keep copies every list of dir with one of suffixes and whose feed (the file name up to its first dot) is configured,
// and removes the copies of every other feed. A copy carries its list's modification time, so a list whose copy has the
// same one is not copied again. A list that is gone from dir keeps its copy.
func (k keptLists) keep(dir string, configured func(feed string) bool, suffixes ...string) error {
	if k == "" {
		return nil
	}
	if err := os.MkdirAll(string(k), 0o700); err != nil {
		return err
	}
	feed := func(path string) string { name, _, _ := strings.Cut(filepath.Base(path), "."); return name }
	held, errs := os.ReadDir(string(k))
	for _, e := range held {
		if !configured(feed(e.Name())) { // a copy a stopped Update left half written has no feed name
			errs = errors.Join(errs, os.Remove(k.path(e.Name())))
		}
	}
	for _, suffix := range suffixes {
		lists, err := filepath.Glob(filepath.Join(dir, "*"+suffix))
		errs = errors.Join(errs, err)
		for _, list := range lists {
			if configured(feed(list)) {
				errs = errors.Join(errs, k.copy(list))
			}
		}
	}
	return errs
}

func (k keptLists) copy(list string) (err error) {
	in, err := os.Open(list)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if held, err := os.Stat(k.path(list)); err == nil && held.ModTime().Equal(info.ModTime()) {
		return nil
	}
	out, err := os.CreateTemp(string(k), ".*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name()) // nothing is left of it after the rename
	defer out.Close()
	z, _ := gzip.NewWriterLevel(out, gzip.BestSpeed) // the level is valid
	if _, err := io.Copy(z, in); err != nil {
		return err
	}
	if err := errors.Join(z.Close(), out.Sync(), os.Chtimes(out.Name(), info.ModTime(), info.ModTime())); err != nil {
		return err
	}
	return os.Rename(out.Name(), k.path(list))
}

// keptIssue reports lists that could not be kept: the Update goes on, as it has published them.
func keptIssue(resource string, err error) apply.Issue {
	return apply.Issue{Resource: resource, Stage: "apply", Code: "feed_lists_not_kept",
		Message: "the feeds' lists are not all kept for a reboot that takes the database folder: " + oneLine(err)}
}
