package main

import (
	"errors"
	"os"
	"path/filepath"
)

// movedLogs are the logs Core wrote in the package's log folder before it had its own (issue #4450). The package's main log,
// its error log and its extras log stay where they are: the driver keeps writing those.
var movedLogs = []string{"dnsbl.log", "dns_reply.log", "py_error.log", "dnsbl_parsed_error.log", "ip_parsed_error.log", "maxmind_ver"}

// moveCoreLogs moves each of Core's logs an earlier install kept in from into dir, once: a log dir already holds is kept,
// and only a regular file is copied, never through a link. The old copy is removed once the new one is in place.
func moveCoreLogs(from, dir string, logf func(string, ...any)) {
	for _, name := range movedLogs {
		src, dst := filepath.Join(from, name), filepath.Join(dir, name)
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := copyStatsFile(src, dst); err != nil {
			logf("logs: %s was not moved into %s: %v", src, dir, err)
			continue
		}
		os.Remove(src)
	}
}
