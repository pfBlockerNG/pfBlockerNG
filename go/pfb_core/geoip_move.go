package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// coreGeoIPName tells an entry of the old GeoIP share as Core's by its name: MaxMind's and ipinfo's downloads (GeoLite2-*,
// asn.*), the country folder (cc) and its generations and lock (.cc.*), and the hidden archive links, generations and locks
// beside the downloads (.GeoLite2-*, ..GeoLite2-*).
func coreGeoIPName(name string) bool {
	base := strings.TrimLeft(name, ".")
	return name == "cc" || strings.HasPrefix(name, ".cc.") || strings.HasPrefix(base, "GeoLite2-") || strings.HasPrefix(base, "asn.")
}

// moveGeoIP moves the GeoIP an earlier install kept in the shared folder from into dir, Core's own (issue #4450), so an
// upgraded box keeps its downloads and country lists. Core's entries move by rename: a file or folder named as Core's, and
// a link only when it points, relative and without "..", at an entry of Core's beside it (the country folder's link to its
// generation, an archive member's link through its archive link), so it still resolves once both moved. Another link, or
// what is not Core's, stays. An entry dir already holds is kept, except an empty folder (the package makes an empty
// country folder), which the moved one replaces.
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
		src, dst := filepath.Join(from, e.Name()), filepath.Join(dir, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			to, err := os.Readlink(src)
			first, _, _ := strings.Cut(to, "/")
			if err != nil || filepath.IsAbs(to) || strings.Contains("/"+to+"/", "/../") || !coreGeoIPName(first) {
				continue
			}
		} else if !coreGeoIPName(e.Name()) {
			continue
		}
		if info, err := os.Lstat(dst); err == nil && info.IsDir() {
			os.Remove(dst) // only an empty folder goes
		}
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			logf("GeoIP: %s was not moved into %s: %v", src, dir, err)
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
		err = copyStatsFile(seed, table)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		logf("ASN table: %s was not started from %s: %v", table, seed, err)
	}
}
