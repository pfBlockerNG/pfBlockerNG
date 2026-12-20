//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/localfeed"
)

const localFeedJob = "localfeed"

// answerLocalFeed runs one localfeed job (#5092): it writes the bytes of the local feed j names to the job's stdout, or why
// it refuses the feed to its stderr with exit 1. When Core hangs up it closes both at once, so that a feed's disk
// that does not answer holds up no wait of Core for them. A write that waits for Core ends when Core closes or drains the pipe.
func (s *server) answerLocalFeed(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	defer ctrl.Close()
	defer closeAll(files)
	var o link.Outcome
	switch {
	case len(j.Args) != 1 || len(j.Env) > 0:
		o = link.Outcome{Exit: 126, Err: "refused: the localfeed job takes one file:// URL"}
	case len(files) != 3:
		o = link.Outcome{Exit: 126, Err: "refused: the request has no stdin, stdout and stderr"}
	default:
		go s.watch(ctrl, func() { closeAll(files) })
		if err := copyLocalFeed(j.Args[0], s.feeds, files[1]); err != nil {
			fmt.Fprintln(files[2], err)
			o.Exit = 1
		}
	}
	_ = json.NewEncoder(ctrl).Encode(o)
}

// copyLocalFeed writes the file the local feed URL raw names to w. This Outpost cannot take Core's account, as pfSense's does:
// it serves only a file that everyone may read, its owner and group included (each may be Core's), and looks up no path whose
// folder is not written as one of dirs, since the answer could tell Core what a folder it may not search holds.
func copyLocalFeed(raw string, dirs []string, w io.Writer) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	folder, _ := filepath.Split(u.Path)
	if !slices.ContainsFunc(dirs, func(d string) bool { return folder == filepath.Clean(d)+"/" }) {
		return fmt.Errorf("%s is not in a folder a local feed may sit in, by the folder's configured path", raw)
	}
	refused := fmt.Errorf("%s is not a regular file, directly in a folder a local feed may sit in, that everyone may read (as with mode 0644)", raw)
	f, err := localfeed.Open(raw, dirs)
	if err != nil {
		return refused
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Mode().Perm()&0o444 != 0o444 {
		return refused
	}
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("the local feed could not be read: %w", err)
	}
	return nil
}
