//go:build unix

package feedfetch

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// fetchRsync runs rsync (no rsync client exists in the standard library, and the protocol is far larger than this
// feature) the way the former PHP pfb_download() did: pinned to the vetted address, under `ulimit -f` at twice the ceiling with a
// named refusal over it (#2667), and under the request's wall deadline, which ends the whole process group (#2876).
//
// The login (#5865) is no argument: any user can list those, and a user in the source could change its host. rsync takes the user
// from USER and the password from its standard input. RSYNC_PASSWORD is set and empty, so that rsync never asks a terminal for one.
func (f *Fetcher) fetchRsync(ctx context.Context, src *source, req Request, dst string) transfer {
	from := src.path
	if !f.NoFilter {
		pin, _, reason := f.vet(ctx, src.host)
		if reason != "" {
			return transfer{reason: reason}
		}
		if from = pinRsync(src.path, pin); from == "" {
			return transfer{reason: "feed host could not be pinned"}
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
	if req.BindAddr.IsValid() {
		args = append(args, "--address="+req.BindAddr.Unmap().String()) // rsync connects to no address of the other family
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
	var out bytes.Buffer
	cmd.Stdout = &capped{&out, maxOutput}
	cmd.Stderr = cmd.Stdout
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
			return transfer{reason: "rsync exit " + strconv.Itoa(exit.ExitCode()) + ": " + quoted(out.String(), req.Password)}
		}
		return transfer{reason: "rsync could not run: " + err.Error()}
	}
	if info, err := os.Stat(dst); err != nil || info.Size() > limit {
		os.Remove(dst)
		return transfer{reason: "rsync_too_large"}
	}
	return transfer{status: 200}
}

const maxOutput = 4096 // what is kept of rsync's output

var escapedByte = regexp.MustCompile(`\\#[0-3][0-7]{2}`) // rsync's form of a byte it does not print, and of the \ of such a form in the text

// quoted is rsync's output for a failure's reason, or a note in its place when it holds the password, as a server can send it back,
// or may hold the start of it, cut at the output's limit.
func quoted(out, password string) string {
	plain := escapedByte.ReplaceAllStringFunc(out, func(e string) string {
		b, _ := strconv.ParseUint(e[2:], 8, 8)
		return string([]byte{byte(b)})
	})
	if password != "" && (len(out) >= maxOutput || strings.Contains(plain, password)) {
		return "output left out, it may hold the password"
	}
	return out
}

func removeGlob(pattern string) {
	matches, _ := filepath.Glob(pattern)
	for _, m := range matches {
		os.Remove(m)
	}
}

// capped keeps the first n bytes of rsync's output (a daemon's message can be arbitrarily long) and drops the rest.
type capped struct {
	b *bytes.Buffer
	n int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.n - c.b.Len(); room > 0 {
		c.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
