package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
)

// coreDBFile matches the files Core keeps at the top of its database folder: the master lists, the DNSBL IP lists, the IP
// lists' digest, the top-1m list and its allowlist, the extras' download markers and pfB-DNS's statistics.
var coreDBFile = regexp.MustCompile(`^(?:masterfile|mastercat|DNSBLIP_v[46]\.txt|ip_lists\.xxhash128|top-1m\.csv(?:\.zip\.orig)?|` +
	`pfbalexawhitelist\.txt|[^/]+\.update|pfb_py_(?:dnsbl|resolver)\.sqlite(?:-wal|-shm)?)$`)

// moveCoreDB moves the data 4.0, the one upgrade source, kept in from into dir, Core's subfolder of it (issue #4450), so an
// upgraded box keeps its lists, resource store and DNS statistics: every folder and Core's own files, by rename. Root's
// files stay in from, which root keeps: the settings snapshots the released packages restore, the driver's files 4.0 kept
// there, and any file Core does not know. A link never moves, and an entry dir already holds is kept.
func moveCoreDB(from, dir string, logf func(string, ...any)) {
	entries, err := os.ReadDir(from)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logf("database: %s was not read: %v", from, err)
		}
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		logf("database: %s was not made: %v", dir, err)
		return
	}
	for _, e := range entries {
		src, dst := filepath.Join(from, e.Name()), filepath.Join(dir, e.Name())
		if src == dir || !e.IsDir() && !(e.Type().IsRegular() && coreDBFile.MatchString(e.Name())) {
			continue
		}
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			logf("database: %s was not moved into %s: %v", src, dir, err)
		}
	}
}
