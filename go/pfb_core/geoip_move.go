package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// moveGeoIP moves the GeoIP 4.0, the one upgrade source, kept in the shared folder from into dir, Core's own (issue #4450),
// so an upgraded box keeps its downloads and country lists: each regular file Core downloads (MaxMind's GeoLite2-Country
// edition, ipinfo's asn.*) and the country folder cc, by rename. A link never moves (a nightly box's downloader made some:
// nightly-to-nightly needs no migration), nor does what is not Core's: another GeoLite2 edition, an archive's notices. An
// entry dir already holds is kept, except a folder holding no list (the package makes an empty country folder, and the
// driver's GeoIP read lock can leave its lock file in it), which the moved one replaces.
func moveGeoIP(from, dir string, logf func(string, ...any)) {
	entries, err := os.ReadDir(from)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logf("GeoIP: %s was not read: %v", from, err)
		}
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		logf("GeoIP: %s was not made: %v", dir, err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		download := e.Type().IsRegular() && (strings.HasPrefix(name, "GeoLite2-Country") || strings.HasPrefix(name, "asn."))
		if !download && (name != "cc" || !e.IsDir()) {
			continue
		}
		src, dst := filepath.Join(from, name), filepath.Join(dir, name)
		if info, err := os.Lstat(dst); err == nil && info.IsDir() && onlyDotFiles(dst) {
			os.RemoveAll(dst) // the package's empty folder, or one the driver's read lock left its lock file in
		}
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			logf("GeoIP: %s was not moved into %s: %v", src, dir, err)
		}
	}
}

// onlyDotFiles reports whether dir holds nothing but dot files, which no country list is.
func onlyDotFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") || e.IsDir() {
			return false
		}
	}
	return err == nil
}

// seedASNTable starts Core's ASN table from the one the package ships (issue #4450) when Core has none, or an older one: a
// later package's table replaces it, as a package upgrade replaced the web folder's copy, Core's download included, before.
// The copy keeps the seed's time, the package's source commit time, so the next package compares with it; a table Core's Update
// wrote after that commit is newer and kept, and the next changed ipinfo download rewrites a replaced one. The seed is a regular
// file, never read through a link, copied whole, and stays as shipped.
func seedASNTable(seed, table string, logf func(string, ...any)) {
	shipped, err := os.Lstat(seed)
	if err != nil {
		return
	}
	if info, err := os.Lstat(table); err == nil && !shipped.ModTime().After(info.ModTime()) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	err = os.MkdirAll(filepath.Dir(table), 0o755)
	if err == nil {
		err = copyRegularFile(seed, table)
	}
	if err == nil {
		err = os.Chtimes(table, shipped.ModTime(), shipped.ModTime())
	}
	if err != nil {
		logf("ASN table: %s was not started from %s: %v", table, seed, err)
	}
}
