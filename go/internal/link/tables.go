package link

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

// Tables is the request for the platform's firewall tables, of the CrowdSec bouncer (#4303) and of an Update's Kill States (#4931):
// Args name the operation and its data, a list travels as the request's fd 0, and the Outpost answers with TablesAnswer instead of
// an Outcome.
const Tables = "tables"

// MaxTableList caps a request's address list: the LAPI body cap the bouncer reads its bans under (crowdsec/lapi.go).
const MaxTableList = 256 << 20

// listWait bounds the wait for a request's address list, which Core writes as soon as the request is out.
var listWait = 30 * time.Second

// TableCount is one table as pf holds it: its address count, and whether it exists at all.
type TableCount struct {
	N      int  `json:"n"`
	Exists bool `json:"exists"`
}

// RuleCounters are the absolute counters of a table's block rules.
type RuleCounters struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// TablesAnswer is the Outpost's answer to a tables request, keyed by address family ("v4", "v6"); Err is a refused or
// failed request. Ended is how many connections a kill-listed ended, a failed one too. SetCounters is a set-counters's answer,
// keyed by set name.
type TablesAnswer struct {
	Err         string                  `json:"err,omitempty"`
	Counts      map[string]TableCount   `json:"counts,omitempty"`
	Counters    map[string]RuleCounters `json:"counters,omitempty"`
	Ended       int                     `json:"ended,omitempty"`
	SetCounters map[string]RuleCounters `json:"setCounters,omitempty"`
}

// WriteTables answers a tables request on its control channel: a's JSON, length first.
func WriteTables(ctrl *net.UnixConn, a TablesAnswer) error { return writeFrame(ctrl, a) }

// AskTables sends the tables request args on Core's job link l, with list (nil: none) as its fd 0 and the list's size as its
// last argument, and returns the Outpost's answer, waiting until ctx ends at the latest. A refused or failed request is an error.
func AskTables(ctx context.Context, l *net.UnixConn, args []string, list []byte) (TablesAnswer, error) {
	var a TablesAnswer
	if err := askWithList(ctx, l, Job{Name: Tables, Args: args}, list, &a, maxJob); err != nil {
		return TablesAnswer{}, err
	}
	if a.Err != "" {
		return a, errors.New(a.Err)
	}
	return a, nil
}

// askWithList sends the request j on l, with list (nil: none) as its fd 0 and the list's size as its last argument, and reads its
// answer, of limit bytes at most, into a, waiting until ctx ends at the latest.
func askWithList(ctx context.Context, l *net.UnixConn, j Job, list []byte, a any, limit uint32) error {
	if err := ctx.Err(); err != nil { // an already-ended context sends nothing
		return err
	}
	var files []*os.File
	var w net.Conn
	if list != nil {
		// a socket, not a pipe: FreeBSD's kqueue refuses a pipe whose writer has closed, and the Outpost's read takes a deadline
		fds, err := socketpair(syscall.SOCK_STREAM)
		if err != nil {
			return err
		}
		r, mine := os.NewFile(uintptr(fds[1]), "list"), os.NewFile(uintptr(fds[0]), "list")
		defer r.Close()
		w, err = net.FileConn(mine)
		_ = mine.Close()
		if err != nil {
			return err
		}
		defer w.Close() // ends a write the Outpost stopped reading
		files = []*os.File{r}
		j.Args = append(j.Args[:len(j.Args):len(j.Args)], strconv.Itoa(len(list)))
	}
	ctrl, err := startWithin(ctx, l, j, files)
	if err != nil {
		return err
	}
	defer ctrl.Close()
	if w != nil {
		go func() { _, _ = w.Write(list); _ = w.Close() }() // the Outpost reads it as it is written: a list outgrows a pipe
	}
	return await(ctx, ctrl, func() error { return readFrameCap(ctrl, a, limit) })
}

// ReadList reads a tables request's address list from f, a socket: size bytes, as the request declared, within listWait. A size over
// MaxTableList is refused unread, and a list that ends short of it is refused.
func ReadList(f *os.File, size string) ([]byte, error) {
	n, err := strconv.Atoi(size)
	if err != nil || n < 0 || strconv.Itoa(n) != size {
		return nil, fmt.Errorf("the list's size %q is no byte count", size)
	}
	if n > MaxTableList {
		return nil, fmt.Errorf("the list's %d bytes are over the cap of %d", n, MaxTableList)
	}
	r, err := net.FileConn(f) // a close-on-exec, non-blocking copy: Start's Fd() left the descriptor, shared with Core's end, blocking
	if err != nil {
		return nil, fmt.Errorf("the list: %w", err)
	}
	defer r.Close()
	if err := r.SetReadDeadline(time.Now().Add(listWait)); err != nil {
		return nil, fmt.Errorf("the list: %w", err)
	}
	list := make([]byte, n)
	if _, err := io.ReadFull(r, list); err != nil {
		return nil, fmt.Errorf("the list ends short of its %d bytes: %w", n, err)
	}
	return list, nil
}
