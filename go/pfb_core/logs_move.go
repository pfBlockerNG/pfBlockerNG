package main

import (
	"errors"
	"os"
	"path/filepath"
)

// movedLogs are the logs Core wrote in the package's log folder before it had its own (issue #4450). The package's main log,
// its error log and its extras log stay where they are: the driver keeps writing those. The last four are the firewall events', which the
// driver wrote until issue #4725.
var movedLogs = []string{"dnsbl.log", "dns_reply.log", "py_error.log", "dnsbl_parsed_error.log", "ip_parsed_error.log", "maxmind_ver",
	"ip_block.log", "ip_permit.log", "ip_match.log", "unified.log"}

// moveCoreLogs moves each of Core's logs an earlier install kept in from into dir, once: a log dir already holds is kept,
// and only a regular file is moved, never a link; dir is made for the first. dir is in from, so the move is a rename: the log keeps its mode and needs
// no space.
func moveCoreLogs(from, dir string, logf func(string, ...any)) {
	for _, name := range movedLogs {
		src, dst := filepath.Join(from, name), filepath.Join(dir, name)
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		info, err := os.Lstat(src)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err == nil && !info.Mode().IsRegular() {
			err = errors.New("not a regular file")
		}
		if err == nil {
			err = os.MkdirAll(dir, 0o755)
		}
		if err == nil {
			err = os.Rename(src, dst)
		}
		if err != nil {
			logf("logs: %s was not moved into %s: %v", src, dir, err)
		}
	}
}
