//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/localfeed"
)

const localFeedJob = "localfeed"

// answerLocalFeed runs one localfeed job (#5092): it writes the bytes of the local feed j names to the job's stdout, or why
// it refuses the feed to its stderr with exit 1. It ends when Core hangs up.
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
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.watch(ctrl, cancel)
		if err := copyLocalFeed(ctx, j.Args[0], s.feeds, files[1]); err != nil {
			fmt.Fprintln(files[2], err)
			o.Exit = 1
		}
	}
	_ = json.NewEncoder(ctrl).Encode(o)
}

// copyLocalFeed writes the file the local feed URL raw names to w. This Outpost cannot take Core's account, as pfSense's does,
// so it serves only a file everyone may read: never one that its own rights open and Core's do not.
func copyLocalFeed(ctx context.Context, raw string, dirs []string, w io.Writer) error {
	f, err := localfeed.Open(raw, dirs)
	if err == nil {
		defer f.Close()
		var info os.FileInfo
		if info, err = f.Stat(); err == nil && info.Mode().Perm()&0o004 == 0 {
			err = os.ErrPermission
		}
	}
	if err != nil {
		return fmt.Errorf("%s is not a regular file that everyone may read, directly in a folder a local feed may sit in", raw)
	}
	if _, err := io.Copy(w, untilDone{ctx, f}); err != nil {
		return fmt.Errorf("the local feed could not be read: %w", err)
	}
	return nil
}

// untilDone reads from r until ctx ends.
type untilDone struct {
	ctx context.Context
	r   io.Reader
}

func (u untilDone) Read(p []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.r.Read(p)
}
