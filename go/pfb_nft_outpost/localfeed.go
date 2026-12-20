//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"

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
// it serves only a file that its group and everyone may read (a group denied is denied though everyone is not), and looks up no
// path that climbs with "..", whose answer would tell Core any name in a folder it may not search. A symlink is followed.
func copyLocalFeed(raw string, dirs []string, w io.Writer) error {
	refused := fmt.Errorf("%s is not a regular file that its group and everyone may read, directly in a folder a local feed may sit in", raw)
	if u, err := url.Parse(raw); err != nil {
		return refused
	} else if slices.Contains(strings.Split(u.Path, "/"), "..") {
		return fmt.Errorf("%s has a \"..\" in its path, which this platform does not follow", raw)
	}
	f, err := localfeed.Open(raw, dirs)
	if err != nil {
		return refused
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Mode().Perm()&0o044 != 0o044 {
		return refused
	}
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("the local feed could not be read: %w", err)
	}
	return nil
}
