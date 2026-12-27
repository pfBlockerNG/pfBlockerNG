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
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// KeptListsDir is the folder of Core's state with a gzip copy of each configured feed's parsed lists and of DNSBLIP's lists
// (issue #5002). A reboot of a box whose /var is a RAM disk takes the database folder but not Core's state: the next Update
// puts the lists back, so a feed it cannot fetch keeps its last list, as it does while its files are there.
const KeptListsDir = "lists"

// What an issue about the lists names.
const (
	keptIP    = "ip-set/feeds"
	keptDNSBL = "dnsbl/feeds" // DNSBLIP's lists too
)

// keptLists are the lists files of the folder live, and their copies in the folder kept.
type keptLists struct {
	resource   string // keptIP or keptDNSBL
	live, kept string
	files      [][]string // each feed's: its lists, then the record they go with
}

// keptLists are the lists of every scope.
func (u *updater) keptLists() []keptLists {
	kept := filepath.Join(u.stateDir, KeptListsDir)
	ip := keptLists{resource: keptIP, live: u.db("original"), kept: filepath.Join(kept, "ip")}
	names := keptLists{resource: keptDNSBL, live: u.db("dnsbl"), kept: filepath.Join(kept, "dnsbl")}
	dnsblip := keptLists{resource: keptDNSBL, live: u.loop.DBDir, kept: filepath.Join(kept, "dnsblip")}
	for _, f := range u.enabledFeeds() {
		k := &ip
		if f.Kind == "dnsbl" {
			k = &names
		}
		if feedstage.ValidName(f.Name) { // else never joined into a path
			files := feedstage.ListFiles(f.Kind, f.Name)
			if f.WhoisConvert {
				files = append(files, f.Name+feedstage.ResolvedSource) // else a list set to Never is resolved again (issue #5857)
			}
			k.files = append(k.files, files)
		}
	}
	if u.shared != nil {
		for _, l := range slices.Concat(u.shared.set.Lists, u.shared.set.Held) {
			k := &ip
			if l.Kind == "dnsbl" {
				k = &names
			}
			k.files = append(k.files, feedrun.ListFiles(l))
		}
	}
	for _, s := range dnsblipSets(u.snap) { // the DNSBL build writes them, and an ip Update reads them
		dnsblip.files = append(dnsblip.files, []string{s.Alias + ".txt"})
	}
	return []keptLists{names, ip, dnsblip}
}

// restoreLists puts back every list a reboot took, whatever the scope: an Update reads lists of feeds it does not run. It runs
// once the work list is decided, so a feed without its files is still one to fetch.
func (u *updater) restoreLists() {
	for _, k := range u.keptLists() {
		u.keptIssue(k, "restore", "put back after a reboot took them", k.restore())
	}
}

// keepLists keeps the lists of resource, once their build succeeded and before the Update does anything long.
func (u *updater) keepLists(resource string) {
	for _, k := range u.keptLists() {
		if k.resource == resource {
			u.keptIssue(k, "keep", "kept for a reboot that takes the database folder", k.keep())
		}
	}
}

// keptIssue reports lists that could not be put back or kept: the Update goes on with those it has.
func (u *updater) keptIssue(k keptLists, verb, what string, err error) {
	work := "lists/" + verb + "/" + filepath.Base(k.kept)
	u.did(work)
	if err != nil {
		issue := apply.Issue{Resource: k.resource, Stage: "apply", Code: "feed_lists_not_kept",
			Message: "lists could not be " + what + ": " + oneLine(err)}
		u.issues = append(u.issues, issue)
		u.did(work, u.buildFailures([]apply.Issue{issue})...)
	}
}

// restore writes each list that live lacks and kept has a copy of; the record of a list that is there stays away, as it may be of
// another one. A copy that cannot be read costs its own list alone.
func (k keptLists) restore() (errs error) {
	unpack := func(w io.Writer, r io.Reader) error {
		z, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, z)
		return err
	}
	for _, files := range k.files {
		there := false
		for _, name := range files {
			live := filepath.Join(k.live, name)
			if there = there || exists(live); !exists(live) && !(there && strings.HasSuffix(name, feedstage.ResolvedSource)) {
				errs = errors.Join(errs, copyList(filepath.Join(k.kept, name), live, unpack))
			}
		}
	}
	return errs
}

// keep copies each list of live, and removes every other file of kept: the copies of feeds no longer configured, and what a
// stopped Update left half written. A list that live lacks keeps its copy.
func (k keptLists) keep() error {
	if err := os.MkdirAll(k.kept, 0o700); err != nil {
		return err
	}
	held, errs := os.ReadDir(k.kept)
	configured := slices.Concat(k.files...)
	for _, e := range held {
		if !slices.Contains(configured, e.Name()) {
			errs = errors.Join(errs, os.Remove(filepath.Join(k.kept, e.Name())))
		}
	}
	pack := func(w io.Writer, r io.Reader) error {
		z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed) // the level is valid
		_, err := io.Copy(z, r)
		return cmp.Or(err, z.Close())
	}
	for _, files := range k.files {
		for _, name := range files {
			if err := copyList(filepath.Join(k.live, name), filepath.Join(k.kept, name), pack); err != nil {
				errs = errors.Join(errs, err)
				// The record goes with its lists alone: a new one is not kept, and the one of the copies before goes.
				if record := files[len(files)-1]; strings.HasSuffix(record, feedstage.ResolvedSource) {
					_ = os.Remove(filepath.Join(k.kept, record))
				}
				break
			}
		}
	}
	return errs
}

// copyList writes the file to with what write makes of the file from, whole or not at all, and with from's modification time:
// while to has that time already, it is not written again. Without from there is nothing to do.
func copyList(from, to string, write func(io.Writer, io.Reader) error) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%s: %w", filepath.Base(to), err)
		}
	}()
	in, err := os.Open(from)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if have, err := os.Stat(to); err == nil && have.ModTime().Equal(info.ModTime()) {
		return nil
	}
	out, done, err := scratch(filepath.Dir(to), ".kept-*")
	if err != nil {
		return err
	}
	defer done()
	if err := write(out, in); err != nil {
		return err
	}
	if err := errors.Join(out.Chmod(0o644), out.Sync(), os.Chtimes(out.Name(), info.ModTime(), info.ModTime())); err != nil {
		return err
	}
	return os.Rename(out.Name(), to)
}
