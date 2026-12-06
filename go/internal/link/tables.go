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

// Tables is the CrowdSec bouncer's request for the platform's firewall tables (#4303): Args name the operation and its data,
// a list of addresses travels as the request's fd 0, and the Outpost answers with TablesAnswer instead of an Outcome.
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
// failed request.
type TablesAnswer struct {
	Err      string                  `json:"err,omitempty"`
	Counts   map[string]TableCount   `json:"counts,omitempty"`
	Counters map[string]RuleCounters `json:"counters,omitempty"`
}

// WriteTables answers a tables request on its control channel: a's JSON, length first.
func WriteTables(ctrl *net.UnixConn, a TablesAnswer) error { return writeFrame(ctrl, a) }

// AskTables sends the tables request args on Core's job link l, with list (nil: none) as its fd 0 and the list's size as its
// last argument, and returns the Outpost's answer, waiting until ctx ends at the latest. A refused or failed request is an error.
func AskTables(ctx context.Context, l *net.UnixConn, args []string, list []byte) (TablesAnswer, error) {
	var files []*os.File
	var w *os.File
	if list != nil {
		r, pw, err := os.Pipe()
		if err != nil {
			return TablesAnswer{}, err
		}
		defer r.Close()
		w = pw
		defer w.Close() // ends a write the Outpost stopped reading
		files = []*os.File{r}
		args = append(args[:len(args):len(args)], strconv.Itoa(len(list)))
	}
	ctrl, err := Start(l, Job{Name: Tables, Args: args}, files)
	if err != nil {
		return TablesAnswer{}, err
	}
	defer ctrl.Close()
	if w != nil {
		go func() { _, _ = w.Write(list); _ = w.Close() }() // the Outpost reads it as it is written: a list outgrows a pipe
	}
	var a TablesAnswer
	if err := await(ctx, ctrl, func() error { return readFrame(ctrl, &a) }); err != nil {
		return TablesAnswer{}, err
	}
	if a.Err != "" {
		return a, errors.New(a.Err)
	}
	return a, nil
}

// ReadList reads a tables request's address list from f: size bytes, as the request declared, within listWait. A size over
// MaxTableList is refused unread, and a list that ends short of it is refused.
func ReadList(f *os.File, size string) ([]byte, error) {
	n, err := strconv.Atoi(size)
	if err != nil || n < 0 || strconv.Itoa(n) != size {
		return nil, fmt.Errorf("the list's size %q is no byte count", size)
	}
	if n > MaxTableList {
		return nil, fmt.Errorf("the list's %d bytes are over the cap of %d", n, MaxTableList)
	}
	r, err := pollable(f)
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

// pollable is a close-on-exec copy of f in non-blocking mode, which takes deadlines: Start's Fd() made f's blocking.
func pollable(f *os.File) (*os.File, error) {
	fd, err := FD(f)
	if err != nil {
		return nil, err
	}
	syscall.ForkLock.RLock()
	dup, err := syscall.Dup(fd)
	if err == nil {
		syscall.CloseOnExec(dup)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	if err := syscall.SetNonblock(dup, true); err != nil {
		_ = syscall.Close(dup)
		return nil, err
	}
	return os.NewFile(uintptr(dup), f.Name()), nil
}
