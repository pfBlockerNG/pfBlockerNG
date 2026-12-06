package local

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Lease is one active Kea lease that names its host.
type Lease struct {
	Hostname string // as Kea holds it: a bare name, or one with its domain
	Addr     netip.Addr
}

// Kea is where Kea's leases are read (#4298): its control sockets (lease4-get-all, lease6-get-all, which need its lease_cmds hook),
// else its memfile lease files. An empty path is skipped.
type Kea struct {
	Socket4 string           `json:"socket4"`
	Socket6 string           `json:"socket6"`
	File4   string           `json:"file4"`
	File6   string           `json:"file6"`
	Now     func() time.Time `json:"-"` // nil is the wall clock: a lease file's expired rows are left out
}

const keaMaxReply = 64 << 20

// Leases reads every active lease that names a host, IPv4 then IPv6; each family from its socket, else its file.
func (k Kea) Leases(ctx context.Context) ([]Lease, error) {
	var out []Lease
	var errs []error
	for _, fam := range []struct{ socket, file, command string }{{k.Socket4, k.File4, "lease4-get-all"}, {k.Socket6, k.File6, "lease6-get-all"}} {
		if fam.socket != "" {
			leases, err := keaCommand(ctx, fam.socket, fam.command)
			if err == nil {
				out = append(out, leases...)
				continue
			}
			errs = append(errs, err)
		}
		if fam.file != "" {
			leases, err := k.file(fam.file)
			if err == nil {
				out = append(out, leases...)
				continue
			}
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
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
		Result    int    `json:"result"`
		Text      string `json:"text"`
		Arguments struct {
			Leases []struct {
				IP       string `json:"ip-address"`
				Hostname string `json:"hostname"`
				State    int    `json:"state"`
			} `json:"leases"`
		} `json:"arguments"`
	}
	if err := json.NewDecoder(io.LimitReader(conn, keaMaxReply)).Decode(&reply); err != nil {
		return nil, cmp.Or(ctx.Err(), err)
	}
	if reply.Result != 0 && reply.Result != 3 { // 3: no leases
		return nil, errors.New("kea " + command + ": " + reply.Text)
	}
	var out []Lease
	for _, l := range reply.Arguments.Leases {
		if a, err := netip.ParseAddr(l.IP); err == nil && l.State == 0 && l.Hostname != "" {
			out = append(out, Lease{Hostname: l.Hostname, Addr: a})
		}
	}
	return out, nil
}

// file reads a Kea memfile (CSV, appended to: a later row of an address replaces an earlier one): the rows whose state is default
// (0) and whose expiry has not passed.
func (k Kea) file(path string) ([]Lease, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(io.LimitReader(f, keaMaxReply))
	r.FieldsPerRecord = -1
	head, err := r.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, name := range head {
		col[name] = i
	}
	for _, want := range []string{"address", "expire", "hostname", "state"} {
		if _, ok := col[want]; !ok {
			return nil, errors.New(path + ": no " + want + " column")
		}
	}
	now := time.Now
	if k.Now != nil {
		now = k.Now
	}
	byAddr := map[netip.Addr]string{}
	var order []netip.Addr
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(row) < len(head) {
			continue
		}
		a, err := netip.ParseAddr(row[col["address"]])
		if err != nil {
			continue
		}
		expire, _ := strconv.ParseInt(row[col["expire"]], 10, 64)
		if _, seen := byAddr[a]; !seen {
			order = append(order, a)
		}
		host := strings.TrimSpace(row[col["hostname"]])
		if row[col["state"]] != "0" || expire <= now().Unix() || host == "" {
			host = ""
		}
		byAddr[a] = host
	}
	var out []Lease
	for _, a := range order {
		if host := byAddr[a]; host != "" {
			out = append(out, Lease{Hostname: host, Addr: a})
		}
	}
	return out, nil
}
