//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const ipHoleJob = "iphole"

// answerIPHole runs one iphole job and answers its outcome. A hang-up is ignored, as on pfSense: a punch Core gave up on
// still runs, before the restore that undoes it. Core reads a job's last line as its reason, and nft's error takes several,
// the first saying what failed: the outcome carries that one.
func (s *server) answerIPHole(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	exit, err := s.ipHole(j, len(files))
	o := link.Outcome{Exit: exit}
	if err != nil {
		s.logf("iphole %s: %v", strings.Join(j.Args, " "), err)
		o.Err, _, _ = strings.Cut(err.Error(), "\n")
	}
	_ = ctrl.SetWriteDeadline(time.Now().Add(answerWait))
	if err := json.NewEncoder(ctrl).Encode(o); err != nil {
		s.logf("cannot answer the iphole job: %v", err)
	}
}

// ipHole takes an address out of a pfB_ set (punch) or adds it alone (restore), in the set's file and in nftables, as
// pfb_ip_hole_run() does on pfSense, and returns the exit status: 0 done, 2 refused, 75 an apply runs or the set lock
// cannot be had in time (nothing changed for either), 1 anything else. Either op is done once it holds: Core may send it again.
func (s *server) ipHole(j link.Job, files int) (int, error) {
	if files != 3 || len(j.Args) != 3 || len(j.Env) > 0 || j.Args[0] != "punch" && j.Args[0] != "restore" || !link.IPHoleTarget(j.Args[1], j.Args[2]) {
		return 2, errors.New("refused: the iphole job takes punch or restore, a pfBlockerNG table and an address of its family, and three descriptors")
	}
	op, set, address := j.Args[0], j.Args[1], netip.MustParseAddr(j.Args[2])
	select {
	case s.pass <- struct{}{}:
	default:
		return deferred, errors.New("an apply runs")
	}
	defer func() { <-s.pass }()
	ctx, cancel := context.WithTimeout(context.Background(), requestWait)
	defer cancel()
	unlock, err := s.lock(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return deferred, err
		}
		return 1, err
	}
	defer unlock()
	held, err := os.ReadFile(filepath.Join(s.dir, set))
	if errors.Is(err, os.ErrNotExist) { // refilled from one address, the set would lose the rest: the next apply fetches it whole
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	ms, err := members(held, set[len(set)-2:], false)
	if err != nil {
		return 1, fmt.Errorf("the file of %s does not read: %w", set, err)
	}
	next := append(ms[0], address.String())
	if op == "punch" {
		next = punch(ms[0], address)
	}
	if err := s.loadLocked(ctx, set, body(next), false); err != nil {
		return 1, err
	}
	return 0, nil
}

// punch is ms without a: a prefix that holds a gives way to the prefixes that cover the rest of it.
func punch(ms []string, a netip.Addr) []string {
	var out []string
	for _, m := range ms {
		p, err := netip.ParsePrefix(m)
		if err != nil { // a host
			p, err = netip.MustParseAddr(m).Prefix(a.BitLen())
		}
		if err != nil || !p.Contains(a) {
			out = append(out, m)
			continue
		}
		for bits := p.Bits(); bits < a.BitLen(); bits++ { // halve the prefix that holds a: the other half stays
			other := a.AsSlice()
			other[bits/8] ^= 0x80 >> (bits % 8)
			b, _ := netip.AddrFromSlice(other)
			half := netip.PrefixFrom(b, bits+1).Masked()
			switch {
			case half.Addr().Is4In6(): // ::ffff:0:0/96: no packet carries its addresses, and a set file holds none
			case half.IsSingleIP():
				out = append(out, b.String())
			default:
				out = append(out, half.String())
			}
		}
	}
	return out
}
