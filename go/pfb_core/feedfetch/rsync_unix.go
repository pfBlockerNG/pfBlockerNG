//go:build unix

package feedfetch

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// fetchRsync runs rsync pinned to the vetted address, under `ulimit -f` at twice the ceiling (#2667) and the request's wall deadline,
// which ends the whole process group (#2876). The login is no argument: any user can list those, and a user in the source could change
// its host. RSYNC_PASSWORD is set and empty, so that rsync never asks a terminal for a password (#5865).
func (f *Fetcher) fetchRsync(ctx context.Context, src *source, req Request, dst string) transfer {
	from := src.path
	var bind netip.Addr
	if !f.NoFilter || req.bound() {
		var addrs []netip.Addr
		var reason string
		if f.NoFilter {
			if addrs = f.candidates(ctx, src.host); len(addrs) == 0 {
				return transfer{reason: "feed host did not resolve"}
			}
		} else if addrs, _, reason = f.vet(ctx, src.host); reason != "" {
			return transfer{reason: reason}
		}
		i := slices.IndexFunc(addrs, func(a netip.Addr) bool { _, ok := req.source(a); return ok })
		if i < 0 {
			return transfer{reason: errNoBindFamily.Error()}
		}
		bind, _ = req.source(addrs[i])
		if !f.NoFilter {
			if from = pinRsync(src.path, addrs[i]); from == "" {
				return transfer{reason: "feed host could not be pinned"}
			}
		}
	}
	if strings.ContainsAny(req.Username+req.Password, "\r\n\x00") {
		return transfer{reason: "rsync user or password holds a line break or a NUL"}
	}
	if len(req.Password) > 511 { // rsync reads no more of it, and says nothing
		return transfer{reason: "rsync password is longer than 511 bytes"}
	}
	limit := req.maxBytes()
	args := []string{"-c", `ulimit -f "$1" || exit 1; shift; exec "$@"`, "sh",
		strconv.FormatInt(limit/256, 10), f.RsyncBin, "--timeout=5"}
	if req.Password != "" {
		args = append(args, "--password-file=-")
	}
	if bind.IsValid() {
		args = append(args, "--address="+bind.String()) // rsync connects to no address of the other family
	}
	// rsync's temporary file (".NAME.XXXXXX" beside dst) outlives a kill, this run's or an earlier one's (#3911).
	temps := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	removeGlob(temps)
	defer removeGlob(temps)
	ctx, cancel := context.WithTimeout(ctx, req.timeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", append(args, from, dst)...)
	cmd.Env = append(os.Environ(), "RSYNC_PASSWORD=")
	if req.Username != "" {
		cmd.Env = append(cmd.Env, "USER="+req.Username)
	}
	if req.Password != "" {
		cmd.Stdin = strings.NewReader(req.Password)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	process.DieWithParent(cmd.SysProcAttr) // a killed Core Updater leaves no rsync writing into the feed folder
	var kill *time.Timer
	cmd.Cancel = func() error {
		pgid := -cmd.Process.Pid
		kill = time.AfterFunc(killGrace, func() { syscall.Kill(pgid, syscall.SIGKILL) })
		return syscall.Kill(pgid, syscall.SIGTERM)
	}
	cmd.WaitDelay = killGrace + time.Second
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard // not nil: Run then waits for what rsync started, and the KILL below reaches it
	err := cmd.Run()
	if kill != nil {
		kill.Stop() // the group is gone; never signal a reused pgid
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		os.Remove(dst)
		return transfer{reason: "rsync transfer timed out"}
	}
	if err != nil {
		os.Remove(dst)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return transfer{reason: "rsync exit " + strconv.Itoa(exit.ExitCode())}
		}
		return transfer{reason: "rsync could not run: " + err.Error()}
	}
	if info, err := os.Stat(dst); err != nil || info.Size() > limit {
		os.Remove(dst)
		return transfer{reason: "rsync_too_large"}
	}
	return transfer{status: 200}
}

func removeGlob(pattern string) {
	matches, _ := filepath.Glob(pattern)
	for _, m := range matches {
		os.Remove(m)
	}
}
