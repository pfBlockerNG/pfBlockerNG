package feedfetch

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// publishGeoIP is the geoip branch of the former PHP pfb_download(). A tar (gzipped or not) is extracted with its top folder stripped,
// and its members are published into the share by mergeIntoDir (pfb_geoip_extract_tar_to_share). Every member name is checked before
// anything is written (ADR-46), and only plain files under MaxMind's names reach the share (maxMindMembers). Any other accepted body is
// renamed over target. The body, or the archive's member of that name, must be a MaxMind DB (owner, #4058).
func (f *Fetcher) publishGeoIP(ctx context.Context, mime, raw, share, target string) Result {
	if mime == mimeGzip || mime == mimeTar {
		names, ok := tarNames(ctx, mime, raw)
		if r := memberRefused(names, ok); r != nil {
			return *r
		}
		return published(archiveMerge(raw), share, "geoip", filepath.Base(raw), func(dir string) error {
			return maxMindMembers(dir, f.extractTarStripped(ctx, mime, raw, dir))
		})
	}
	if os.Rename(raw, target) != nil {
		return publishRefused
	}
	return accepted
}

// removeCountryCSVs removes the same data as CSV files, which earlier versions kept in the share: 4.0's files, and the generation of
// Core's own archive with the links to it (issue #291).
func removeCountryCSVs(share string) {
	removeArchive(share, "GeoLite2-Country-CSV.zip", countryCSV)
}

// removeArchive removes from the share what the download of archive leaves there, with its generations, and the members that member tells.
func removeArchive(share, archive string, member func(name string) bool) {
	hidden := "." + archive
	files := []string{archive, archive + ".orig", archive + ".raw", hidden, hidden + ".entry", "." + hidden + ".lock"}
	entries, _ := os.ReadDir(share)
	for _, e := range entries {
		if name := e.Name(); member(name) || slices.Contains(files, name) {
			os.Remove(filepath.Join(share, name))
		} else if isGeneration(hidden, strings.TrimSuffix(name, ".link")) {
			os.RemoveAll(filepath.Join(share, name))
		}
	}
}

// countryCSV reports whether name is a CSV file of MaxMind's: the networks of a family, or the names in a language ("en", "pt-BR").
var countryCSV = regexp.MustCompile(`^GeoLite2-Country-(Blocks-IPv[46]|Locations-[a-z]{2}(-[A-Z]{2})?)\.csv$`).MatchString

// memberRefused is pfb_archive_unsafe_member() as a refusal: an archive that cannot be listed, or its first member name
// that would leave the extraction folder; nil when every name is safe.
func memberRefused(names []string, listed bool) *Result {
	detected := "unlistable-archive"
	if listed {
		if detected = unsafeMember(names); detected == "" {
			return nil
		}
	}
	r := refused("member", "unsafe_member_name", detected)
	return &r
}

// published is a folder publisher (archiveMerge, replaceDir) as a row's outcome: what stopped the extraction of what from
// the archive named detail, else a publication that could not complete.
func published(publish func(string, func(string) error) bool, target, what, detail string,
	extract func(dir string) error) Result {
	var xerr error
	ok := publish(target, func(dir string) error { xerr = extract(dir); return xerr })
	switch {
	case ok:
		return accepted
	case xerr != nil:
		return extractRefused(what, xerr, detail)
	}
	return publishRefused
}

// archiveMerge is mergeIntoDir for the archive downloaded to raw (<download>.raw), named by its download.
func archiveMerge(raw string) func(string, func(string) error) bool {
	archive := strings.TrimSuffix(filepath.Base(raw), ".raw")
	return func(target string, extract func(string) error) bool { return mergeIntoDir(target, archive, extract) }
}

var (
	errUnsafeMember = errors.New("archive member leaves the extraction directory")
	errNotADatabase = errors.New("not a MaxMind DB")
	errNoDatabase   = errors.New("archive holds no database for the row")
)

// rename is os.Rename, a test seam for a publication that fails part-way.
var rename = os.Rename

// unsafeMember is pfb_archive_unsafe_member(): the first name that is absolute, has a ".." component, a component over
// 255 bytes or is over 1024 bytes; "" when there is none.
func unsafeMember(names []string) string {
	for _, n := range names {
		if n == "" {
			continue
		}
		if n[0] == '/' || len(n) > 1024 {
			return n
		}
		for _, c := range strings.Split(n, "/") {
			if c == ".." || len(c) > 255 {
				return n
			}
		}
	}
	return ""
}

// tarNames is `tar -tf`: the member names, or false when the archive cannot be listed or its list is over maxListing.
func tarNames(ctx context.Context, mime, path string) ([]string, bool) {
	var names []string
	left := maxListing
	err := walkTar(ctx, mime, path, func(h *tar.Header, _ io.Reader) error {
		if left -= memberCost + len(h.Name); left < 0 {
			return errListing
		}
		names = append(names, strings.Clone(h.Name)) // h.Name can be a part of the whole extended header
		return nil
	})
	return names, err == nil
}

func walkTar(ctx context.Context, mime, path string, each func(*tar.Header, io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var src io.Reader = f
	if mime == mimeGzip || mime == mimeBzip2 {
		if src, err = inflate(ctx, mime, f); err != nil {
			return err
		}
	}
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return err
		}
		if err := each(h, ctxReader{ctx, tr}); err != nil {
			return err
		}
	}
}

// stripped is the member's name with its first component removed (--strip=1; a leading "." is that component, and a run
// of separators after it is skipped, as bsdtar takes it): "" when nothing is left.
func stripped(name string) string {
	_, rest, ok := strings.Cut(name, "/")
	if !ok {
		return ""
	}
	return strings.TrimSuffix(strings.TrimLeft(rest, "/"), "/")
}

func (f *Fetcher) extractTarStripped(ctx context.Context, mime, raw, dir string) error {
	return walkTar(ctx, mime, raw, func(h *tar.Header, r io.Reader) error {
		name := stripped(h.Name)
		if h.Typeflag == tar.TypeLink && path.Clean(stripped(h.Linkname)) == path.Clean(name) {
			return nil // a hard link to its own name (GNU tar's second copy of a file) leaves that file in place
		}
		return f.writeMember(dir, name, h.Typeflag == tar.TypeDir, regularMember(h), r)
	})
}

// regularMember tells a tar member that holds a file's bytes. Its type flag decides, never its mode bits, and a type
// tar does not know is a regular file, as POSIX and both tars take it; links, special files, folders, pax global
// headers and GNU dump-folder and volume-label entries are not.
func regularMember(h *tar.Header) bool {
	switch h.Typeflag {
	case tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeDir, tar.TypeFifo, tar.TypeXGlobalHeader, 'D', 'V':
		return false
	}
	return true
}

// writeMember writes one stripped member under dir: a directory, or a regular file under the per-file ceiling.
// A link or special member is skipped where tar would create it (owner, plan of #3978): a symbolic link in a published
// folder would read its target as data. A later member replaces the earlier file of its name.
func (f *Fetcher) writeMember(dir, name string, isDir, isReg bool, r io.Reader) error {
	rel := filepath.FromSlash(name)
	if filepath.Clean(rel) == "." { // no name, or the extraction folder itself
		return nil
	}
	// unsafeMember refused such names before extraction; this keeps the write itself inside dir.
	if !filepath.IsLocal(rel) {
		return errUnsafeMember
	}
	p := filepath.Join(dir, rel)
	if isDir {
		if info, err := os.Lstat(p); err == nil && !info.IsDir() {
			if err := removeEarlier(p); err != nil {
				return err
			}
		}
		return os.MkdirAll(p, 0o755)
	}
	// A later member of a name replaces the earlier one, never writing through a hard link it shares; a skipped member
	// drops it too.
	if err := removeEarlier(p); err != nil {
		return err
	}
	if !isReg {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(&capWriter{w: out, left: f.ceiling()}, r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// mergeIntoDir publishes an archive's entries into target, the share (#4142). extract fills a generation reached through
// one hidden link per archive, target/.<archive>, which swapDir swaps in one step, dropping the older ones (MaxMind requires current data, #5907), and each entry is a fixed link
// through it (<entry> -> .<archive>/<entry>), so every entry of the archive switches with that one rename and a reader
// never sees two generations of it. An entry that is still a real file, or a link this code did not make, becomes its
// link by one rename; one that a newer generation no longer holds reads as missing. A member named with a leading dot,
// a live directory, a live link to a folder (the country folder among them) or a member directory over a live file
// refuses the whole publication before anything changes. An entry relink that fails after the archive link switched
// reports a failed publication, and the next one finishes the switch.
func mergeIntoDir(target, archive string, extract func(dir string) error) bool {
	if archive == "" || strings.HasPrefix(archive, ".") || strings.Contains(archive, "/") || strings.HasSuffix(archive, ".entry") {
		return false // it would name no link of its own beside the entries, or another archive's lock or temp link
	}
	if info, err := os.Lstat(target); err != nil || !info.IsDir() {
		return false
	}
	hidden := "." + archive
	var names []string
	if !swapDir(filepath.Join(target, hidden), false, func(dir string) error {
		if err := extract(dir); err != nil {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !mergeable(target, e) {
				return errLiveEntry
			}
			names = append(names, e.Name())
		}
		if slices.ContainsFunc(names, isDatabase) {
			// the archive is accepted: a run killed from here on leaves its database marked, without the language that failed with the one before
			os.WriteFile(filepath.Join(target, GeoIPUnconverted), nil, 0o644)
		}
		return nil
	}) {
		return false
	}
	tmp := filepath.Join(target, hidden+".entry")
	os.Remove(tmp) // a killed run's
	for _, name := range names {
		live, want := filepath.Join(target, name), hidden+"/"+name
		if to, err := os.Readlink(live); err == nil && to == want {
			continue
		}
		if os.Symlink(want, tmp) != nil || rename(tmp, live) != nil {
			os.Remove(tmp)
			return false
		}
	}
	return true
}

// errLiveEntry is a member that may not replace what stands at its name in the share.
var errLiveEntry = errors.New("member may not replace its live entry")

// mergeable reports whether the staged entry e may take its name in target: not a dot name (which covers the country
// folder's lock .cc.lock and its generations .cc.*), not cc, the country folder's link (#4142), and either nothing
// there, an entry link of this code (entryLink), or, for a member file, a file or a link that names no folder (dangling,
// or to a file). A link to a folder, or one whose target cannot be told, refuses, where PHP's merge replaces any link:
// the country folder is one.
func mergeable(target string, e os.DirEntry) bool {
	if strings.HasPrefix(e.Name(), ".") || e.Name() == "cc" {
		return false
	}
	live := filepath.Join(target, e.Name())
	info, err := os.Lstat(live)
	switch {
	case os.IsNotExist(err):
		return true
	case err != nil || info.IsDir():
		return false
	case info.Mode()&os.ModeSymlink != 0:
		if to, _ := os.Readlink(live); entryLink(target, to, e.Name()) {
			return true
		}
		if to, err := os.Stat(live); err == nil && to.IsDir() || err != nil && !os.IsNotExist(err) {
			return false // a link to a folder (the country folder, or an administrator's), or one that cannot be told
		}
	}
	return !e.IsDir()
}

// entryLink reports whether to, the text of the link at target/name, is an entry link of this code:
// .<archive>/<name>, where target/.<archive> is an archive link to one of its generations.
func entryLink(target, to, name string) bool {
	archive, entry, ok := strings.Cut(to, "/")
	if !ok || entry != name || !strings.HasPrefix(archive, ".") || archive == "." || archive == ".." {
		return false
	}
	link := filepath.Join(target, archive)
	gen, err := os.Readlink(link)
	if err != nil {
		return false
	}
	_, ours := generationOf(link, gen)
	return ours
}

// countryMembers are the names MaxMind ships at the top of the GeoLite2 Country database archive once its dated folder is stripped.
// README.txt is listed although the archive does not ship it today. A listed name may be missing; no other name may be present.
var countryMembers = []string{"COPYRIGHT.txt", "LICENSE.txt", "README.txt", "GeoLite2-Country.mmdb"}

// foreignMember is an extracted top-level entry that is not a plain file under one of countryMembers.
type foreignMember string

func (m foreignMember) Error() string { return "archive member MaxMind does not ship: " + string(m) }

// maxMindMembers refuses an extraction (err already nil) whose top level holds anything but plain files under MaxMind's
// names, or that has no database among them (owner, #4058). The share also holds the ASN database and other downloads' scratch and change-check files, so a foreign
// name, or a folder at any name, would replace or block them.
func maxMindMembers(dir string, err error) error {
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !slices.Contains(countryMembers, e.Name()) {
			return foreignMember(e.Name())
		}
	}
	db := filepath.Join(dir, "GeoLite2-Country.mmdb")
	if _, err := os.Lstat(db); err != nil {
		return errNoDatabase
	}
	if !maxMindDB(db) {
		return errNotADatabase
	}
	return nil
}

// RemoveFormerCountrySource removes the databases in the share that are not of the settings' provider: once the lists were made from that
// one's, nothing reads the others (issue #291).
func (s ExtrasSettings) RemoveFormerCountrySource(share string) {
	row := s.countryRow()
	for _, lite := range []string{"ipinfo_lite.mmdb", "ip2location_lite.mmdb"} {
		if lite != row.File {
			os.Remove(filepath.Join(share, lite))
			os.Remove(filepath.Join(share, lite+".raw")) // of a download that was killed
		}
	}
	if !row.byToken() {
		return
	}
	removeArchive(share, "GeoLite2-Country.tar.gz", func(name string) bool { return slices.Contains(countryMembers, name) })
	removeCountryCSVs(share)
}
