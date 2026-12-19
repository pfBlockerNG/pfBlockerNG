package update

import (
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// KeptListsDir is the folder of Core's state with a gzip copy of each configured feed's parsed lists and of DNSBLIP's lists
// (issue #5002). A reboot of a box whose /var is a RAM disk takes the database folder but not Core's state: the next Update
// puts the lists back, so a feed it cannot fetch keeps its last list, as it does while its files are there.
const KeptListsDir = "lists"

// keptLists are the lists files of the folder live, and their copies in the folder kept.
type keptLists struct {
	resource   string // what an issue names
	live, kept string
	files      []string
}

func (u *updater) keptLists(scope, live string) keptLists {
	k := keptLists{resource: "dnsbl/feeds", live: live, kept: filepath.Join(u.stateDir, KeptListsDir, scope)}
	if scope == "ip" {
		k.resource = "ip-set/feeds"
	}
	for _, f := range worklist.Enabled(worklist.Input{Settings: u.snap, BlacklistDir: u.loop.DBDir}, scope) {
		if feedstage.ValidName(f.Name) { // else never joined into a path
			k.files = append(k.files, feedstage.ListFiles(f.Kind, f.Name)...)
		}
	}
	return k
}

func (u *updater) keptDNSBL() keptLists { return u.keptLists("dnsbl", u.db("dnsbl")) }
func (u *updater) keptIP() keptLists    { return u.keptLists("ip", u.db("original")) }

// keptDNSBLIP are the lists of sets, which the DNSBL build writes and an ip Update reads.
func (u *updater) keptDNSBLIP(sets []GeoSet) keptLists {
	k := keptLists{resource: "dnsbl/feeds", live: u.loop.DBDir, kept: filepath.Join(u.stateDir, KeptListsDir, "dnsblip")}
	for _, s := range sets {
		k.files = append(k.files, s.Alias+".txt")
	}
	return k
}

// restoreLists puts back every list a reboot took, whatever the scope: an Update reads lists of feeds it does not run. It runs
// once the work list is decided, so a feed without its files is still one to fetch.
func (u *updater) restoreLists() {
	for _, k := range []keptLists{u.keptDNSBL(), u.keptIP(), u.keptDNSBLIP(dnsblipSets(u.snap))} {
		u.keptIssue(k, "put back after a reboot took them", k.restore())
	}
}

func (u *updater) keepLists(k keptLists) {
	u.keptIssue(k, "kept for a reboot that takes the database folder", k.keep())
}

// keptIssue reports lists that could not be put back or kept: the Update goes on with those it has.
func (u *updater) keptIssue(k keptLists, what string, err error) {
	if err != nil {
		u.issues = append(u.issues, apply.Issue{Resource: k.resource, Stage: "apply", Code: "feed_lists_not_kept",
			Message: "lists could not be " + what + ": " + oneLine(err)})
	}
}

// restore writes each list that live lacks and kept has a copy of. A copy that cannot be read costs its own list alone.
func (k keptLists) restore() (errs error) {
	for _, name := range k.files {
		if exists(filepath.Join(k.live, name)) {
			continue
		}
		err := copyList(filepath.Join(k.kept, name), filepath.Join(k.live, name), 0o644, func(w io.Writer, r io.Reader) error {
			z, err := gzip.NewReader(r)
			if err != nil {
				return err
			}
			_, err = io.Copy(w, z)
			return err
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = errors.Join(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errs
}

// keep copies each list of live, and removes every other file of kept: the copies of feeds no longer configured, and what a
// stopped Update left half written. A copy has its list's modification time, and is not written again while that stands. A
// list that live lacks keeps its copy.
func (k keptLists) keep() error {
	if err := os.MkdirAll(k.kept, 0o700); err != nil {
		return err
	}
	held, errs := os.ReadDir(k.kept)
	for _, e := range held {
		if !slices.Contains(k.files, e.Name()) {
			errs = errors.Join(errs, os.Remove(filepath.Join(k.kept, e.Name())))
		}
	}
	for _, name := range k.files {
		list, kept := filepath.Join(k.live, name), filepath.Join(k.kept, name)
		info, err := os.Stat(list)
		if err == nil {
			if have, e := os.Stat(kept); e == nil && have.ModTime().Equal(info.ModTime()) {
				continue
			}
			err = copyList(list, kept, 0o600, func(w io.Writer, r io.Reader) error {
				z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed) // the level is valid
				_, err := io.Copy(z, r)
				return cmp.Or(err, z.Close())
			})
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = errors.Join(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errs
}

// copyList writes the file to with what write makes of the file from, whole or not at all, with from's modification time.
func copyList(from, to string, mode fs.FileMode, write func(io.Writer, io.Reader) error) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, done, err := scratch(filepath.Dir(to), ".kept-*")
	if err != nil {
		return err
	}
	defer done()
	if err := write(out, in); err != nil {
		return err
	}
	if err := errors.Join(out.Chmod(mode), out.Sync(), os.Chtimes(out.Name(), info.ModTime(), info.ModTime())); err != nil {
		return err
	}
	return os.Rename(out.Name(), to)
}
