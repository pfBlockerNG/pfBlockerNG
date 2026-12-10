package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// coreGeoIPName tells an entry of the old GeoIP share as Core's by its name: its downloads (MaxMind's GeoLite2-Country
// edition, ipinfo's asn.*), the country folder (cc) and its generations and lock (.cc.*), and the hidden archive links,
// generations and locks beside the downloads (.GeoLite2-Country*, ..GeoLite2-Country*). Another GeoLite2 edition is not
// Core's: Core never downloads one.
func coreGeoIPName(name string) bool {
	base := strings.TrimLeft(name, ".")
	return name == "cc" || strings.HasPrefix(name, ".cc.") || strings.HasPrefix(base, "GeoLite2-Country") || strings.HasPrefix(base, "asn.")
}

// coreGeoIPLink tells a link of the old share as Core's: a link named as Core's to a generation beside it (cc, an archive's
// hidden link), or an archive member's link through its archive's hidden link (<name> -> .<archive>/<name>, extras_geoip.go
// mergeIntoDir), whatever the member's name. Either still resolves once it and its target moved.
func coreGeoIPLink(name, to string) bool {
	archive, member, nested := strings.Cut(to, "/")
	if nested {
		return member == name && strings.HasPrefix(archive, ".") && coreGeoIPName(archive)
	}
	return coreGeoIPName(name) && strings.HasPrefix(to, ".") && coreGeoIPName(to)
}

// moveGeoIP moves the GeoIP an earlier install kept in the shared folder from into dir, Core's own (issue #4450), so an
// upgraded box keeps its downloads and country lists. Core's entries move by rename, links first: a link only as
// coreGeoIPLink tells, and a generation or archive folder only when no link left behind still points at it. What is not
// Core's stays. An entry dir already holds is kept, except an empty folder (the package makes an empty country folder),
// which the moved one replaces.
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
	move := func(name string) bool {
		src, dst := filepath.Join(from, name), filepath.Join(dir, name)
		if info, err := os.Lstat(dst); err == nil && info.IsDir() {
			os.Remove(dst) // only an empty folder goes
		}
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			return false
		}
		if err := os.Rename(src, dst); err != nil {
			logf("GeoIP: %s was not moved into %s: %v", src, dir, err)
			return false
		}
		return true
	}
	pinned := map[string]bool{} // what a link that stays points at
	for _, e := range entries {
		if e.Type()&os.ModeSymlink == 0 {
			continue
		}
		to, err := os.Readlink(filepath.Join(from, e.Name()))
		if err != nil || !coreGeoIPLink(e.Name(), to) || !move(e.Name()) {
			first, _, _ := strings.Cut(to, "/")
			pinned[first] = true
		}
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink == 0 && coreGeoIPName(e.Name()) && !pinned[e.Name()] {
			move(e.Name())
		}
	}
}

// seedASNTable starts Core's ASN table from the one the package ships (issue #4450) when Core has none: a regular file,
// never read through a link, copied whole. The package's table stays as shipped; Core's Update rewrites its own.
func seedASNTable(seed, table string, logf func(string, ...any)) {
	if _, err := os.Lstat(table); !errors.Is(err, os.ErrNotExist) {
		return
	}
	err := os.MkdirAll(filepath.Dir(table), 0o755)
	if err == nil {
		err = copyRegularFile(seed, table)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		logf("ASN table: %s was not started from %s: %v", table, seed, err)
	}
}
