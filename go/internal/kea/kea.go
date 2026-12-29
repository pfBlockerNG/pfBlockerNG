// Package kea reads Kea's DHCP leases for the platform document (#4448): the pfSense driver's reader, never Core's.
package kea

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// Lease is one active Kea lease that names its host.
type Lease struct {
	Hostname string // as Kea holds it: a bare name, or one with its domain
	Addr     netip.Addr
	Expires  int64 // Unix seconds
}

// Family is where one address family's leases are read (#4298, #4448): Kea's control socket (lease4-get-all or lease6-get-all,
// which need its lease_cmds hook), else its memfile lease file. An empty path is skipped; both empty is no Kea for the family.
type Family struct {
	V6     bool
	Socket string
	File   string
	Now    func() time.Time // nil is the wall clock: a lease file's expired rows are left out
}

const keaMaxReply = 64 << 20

const stateDefault = 0 // Kea's state of a lease in use

// afterRead, when set, is called with each lease file's name once the file reader has tried it: tests change the files there.
var afterRead func(name string)

// Section reads the family's active leases that name a host, as a platform document section: absent without a socket or a file,
// failed when neither can be read (a lease file that does not exist holds no leases), else loaded, ordered by address.
func (f Family) Section(ctx context.Context) platform.Leases {
	if f.Socket == "" && f.File == "" {
		return platform.Leases{Section: platform.Section{State: platform.Absent}}
	}
	leases, err := f.leases(ctx)
	if err != nil {
		return platform.Leases{Section: platform.Fail(err)}
	}
	slices.SortFunc(leases, func(a, b Lease) int { return cmp.Or(a.Addr.Compare(b.Addr), cmp.Compare(a.Hostname, b.Hostname)) })
	out := platform.Leases{Section: platform.Section{State: platform.Loaded}, Leases: []platform.Lease{}}
	for _, l := range leases {
		out.Leases = append(out.Leases, platform.Lease{Hostname: l.Hostname, Address: l.Addr.String(), Expires: l.Expires})
	}
	return out
}

// leases reads the family from its socket, else its file. Its error names neither: the document names no path.
func (f Family) leases(ctx context.Context) ([]Lease, error) {
	command := "lease4-get-all"
	if f.V6 {
		command = "lease6-get-all"
	}
	var errs []error
	if f.Socket != "" {
		leases, err := keaCommand(ctx, f.Socket, command)
		if err == nil {
			return leases, nil
		}
		errs = append(errs, errors.New("the control socket: "+pathless(err)))
	}
	if f.File != "" {
		leases, err := f.file(f.File)
		switch {
		case err == nil:
			return leases, nil
		case !errors.Is(err, os.ErrNotExist):
			errs = append(errs, errors.New("the lease file: "+pathless(err)))
		}
	}
	return nil, errors.Join(errs...)
}

// pathless is err's text without the path a dial or an open puts in it.
func pathless(err error) string {
	var op *net.OpError
	var pe *fs.PathError
	switch {
	case errors.As(err, &op):
		return op.Op + ": " + op.Err.Error()
	case errors.As(err, &pe):
		return pe.Op + ": " + pe.Err.Error()
	}
	return err.Error()
}

// keaCommand sends command on Kea's control socket and reads its leases.
func keaCommand(ctx context.Context, socket, command string) ([]Lease, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })() // a cancel ends the exchange too, not only the deadline
	if _, err := conn.Write([]byte(`{"command":"` + command + `"}`)); err != nil {
		return nil, cmp.Or(ctx.Err(), err)
	}
	var reply struct {
		Result    int `json:"result"`
		Arguments struct {
			Leases []struct {
				IP       string `json:"ip-address"`
				Hostname string `json:"hostname"`
				State    int    `json:"state"`
				CLTT     int64  `json:"cltt"`
				ValidLft int64  `json:"valid-lft"`
			} `json:"leases"`
		} `json:"arguments"`
	}
	if err := json.NewDecoder(io.LimitReader(conn, keaMaxReply)).Decode(&reply); err != nil {
		return nil, cmp.Or(ctx.Err(), err)
	}
	const success, noLeases = 0, 3
	if reply.Result != success && reply.Result != noLeases { // Kea's text may name a path, so it stays out
		return nil, fmt.Errorf("kea %s answered result %d", command, reply.Result)
	}
	var out []Lease
	for _, l := range reply.Arguments.Leases {
		if a, err := netip.ParseAddr(l.IP); err == nil && l.State == stateDefault && l.Hostname != "" {
			out = append(out, Lease{Hostname: l.Hostname, Addr: a, Expires: l.CLTT + l.ValidLft})
		}
	}
	return out, nil
}

// file reads a Kea memfile (CSV, appended to: a later row of an address replaces an earlier one) as Kea itself loads it, so that
// its lease file cleanup drops no valid lease (#4538): the cleanup's finished output (.completed), else the snapshot (.2) and the
// file being cleaned (.1), then the live file. A read that the cleanup overtakes (a file renamed meanwhile) is read again. It
// keeps the rows whose state is default (0) and whose expiry has not passed; Core still drops each lease once it expires.
// A file that does not exist holds no rows; os.ErrNotExist when none does.
func (f Family) file(path string) ([]Lease, error) {
	files := memfile{completed: path + ".completed", snapshot: path + ".2", cleaning: path + ".1", live: path}
	for range 3 {
		before := files.stat()
		leases, err := f.read(files, before[files.completed] != nil)
		if err != nil || sameFiles(before, files.stat()) {
			return leases, err
		}
	}
	return nil, errors.New("the lease files kept changing while read")
}

// memfile is the files of a memfile. completed stands in for snapshot and cleaning.
type memfile struct{ completed, snapshot, cleaning, live string }

// stat is the files as they are now, by name, nil for one that does not exist.
func (m memfile) stat() map[string]os.FileInfo {
	infos := map[string]os.FileInfo{}
	for _, name := range []string{m.completed, m.snapshot, m.cleaning, m.live} {
		infos[name], _ = os.Stat(name)
	}
	return infos
}

// sameFiles reports whether a and b name the same files.
func sameFiles(a, b map[string]os.FileInfo) bool {
	for name := range a {
		if (a[name] == nil) != (b[name] == nil) || a[name] != nil && !os.SameFile(a[name], b[name]) {
			return false
		}
	}
	return true
}

// read reads the memfile's files once, in the order Kea loads them.
func (f Family) read(files memfile, completed bool) ([]Lease, error) {
	names := []string{files.snapshot, files.cleaning, files.live}
	if completed {
		names = []string{files.completed, files.live}
	}
	byAddr := map[netip.Addr]Lease{}
	read := false
	for _, name := range names {
		switch err := rows(name, func(l Lease) { byAddr[l.Addr] = l }); {
		case err == nil:
			read = true
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
		if afterRead != nil {
			afterRead(name)
		}
	}
	if !read {
		return nil, os.ErrNotExist
	}
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	cut := now().Unix()
	var out []Lease
	for _, l := range byAddr {
		if l.Hostname != "" && l.Expires > cut {
			out = append(out, l)
		}
	}
	return out, nil
}

// rows hands each row of the memfile at path to add, in file order; an inactive row (state not 0) comes with no host name, so it
// ends its address's lease.
func rows(path string, add func(Lease)) error {
	fd, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fd.Close()
	r := csv.NewReader(io.LimitReader(fd, keaMaxReply))
	r.FieldsPerRecord = -1
	head, err := r.Read()
	if err == io.EOF { // an empty file: the cleanup stopped before Kea wrote the new live file's header
		return nil
	}
	if err != nil {
		return err
	}
	col := map[string]int{}
	for i, name := range head {
		col[name] = i
	}
	for _, want := range []string{"address", "expire", "hostname", "state"} {
		if _, ok := col[want]; !ok {
			return errors.New("no " + want + " column")
		}
	}
	for {
		row, err := r.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil || len(row) < len(head) {
			continue
		}
		a, err := netip.ParseAddr(row[col["address"]])
		if err != nil {
			continue
		}
		expire, _ := strconv.ParseInt(row[col["expire"]], 10, 64)
		host := strings.TrimSpace(row[col["hostname"]])
		if row[col["state"]] != strconv.Itoa(stateDefault) {
			host = ""
		}
		add(Lease{Hostname: host, Addr: a, Expires: expire})
	}
}
