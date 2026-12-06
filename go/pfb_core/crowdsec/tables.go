package crowdsec

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// Tables is the bouncer's port to the platform's firewall (#4303): one table per address family, which the platform's
// driver keeps. The bouncer decides every change; the driver only carries it out.
type Tables interface {
	// Counts is both tables' address counts, from one read: a read that fails is an error, never a table missing.
	Counts(ctx context.Context) (map[Family]TableCount, error)
	// Ensure creates the family's table when it is missing, keeping what an existing one holds.
	Ensure(ctx context.Context, fam Family) error
	Replace(ctx context.Context, fam Family, all []netip.Prefix) error
	Patch(ctx context.Context, fam Family, add, del []netip.Prefix) error
	// Flush empties the family's table when it exists.
	Flush(ctx context.Context, fam Family) error
	// KillStates cuts the connections of each address that has any.
	KillStates(ctx context.Context, addrs []netip.Addr) error
	// Counters are the absolute counters of each table's block rules.
	Counters(ctx context.Context) (map[Family]RuleCounters, error)
}

// TableCount is a table's address count, and whether it exists.
type TableCount struct {
	N      int
	Exists bool
}

// RuleCounters are a table's block rules' packet and byte counters.
type RuleCounters struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// outpostTables is the pfSense driver's Tables: the Outpost serves each call over Core's job link.
type outpostTables struct{}

var familyNames = [2]string{"v4", "v6"}

// tablesWait bounds Core's wait for each call. Hanging up stops the request in the Outpost; a table it left half done is
// marked dirty and the next reconcile repairs it.
const tablesWait = 2 * time.Minute

func (outpostTables) ask(ctx context.Context, list []byte, args ...string) (link.TablesAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, tablesWait)
	defer cancel()
	return process.Tables(ctx, args, list)
}

func (t outpostTables) Counts(ctx context.Context) (map[Family]TableCount, error) {
	a, err := t.ask(ctx, nil, "counts")
	if err != nil {
		return nil, err
	}
	out := map[Family]TableCount{}
	for f, name := range familyNames {
		c := a.Counts[name]
		out[Family(f)] = TableCount{N: c.N, Exists: c.Exists}
	}
	return out, nil
}

func (t outpostTables) Ensure(ctx context.Context, fam Family) error {
	_, err := t.ask(ctx, nil, "ensure", familyNames[fam])
	return err
}

func (t outpostTables) Replace(ctx context.Context, fam Family, all []netip.Prefix) error {
	_, err := t.ask(ctx, prefixList(nil, "", all), "replace", familyNames[fam])
	return err
}

func (t outpostTables) Patch(ctx context.Context, fam Family, add, del []netip.Prefix) error {
	_, err := t.ask(ctx, prefixList(prefixList(nil, "+", add), "-", del), "patch", familyNames[fam])
	return err
}

func (t outpostTables) Flush(ctx context.Context, fam Family) error {
	if !process.Linked() {
		return nil // no driver: no table to empty
	}
	_, err := t.ask(ctx, nil, "flush", familyNames[fam])
	return err
}

// killBatch caps a kill request's addresses: each address takes up to two pfctl runs, and each request gets its own wait.
const killBatch = 256

// A batch that fails ends the call: a wedged Outpost costs one wait, and the states left are left, as a failed kill was.
func (t outpostTables) KillStates(ctx context.Context, addrs []netip.Addr) error {
	for batch := range slices.Chunk(addrs, killBatch) {
		var b bytes.Buffer
		for _, a := range batch {
			b.WriteString(a.String())
			b.WriteByte('\n')
		}
		if _, err := t.ask(ctx, b.Bytes(), "kill"); err != nil {
			return err
		}
	}
	return nil
}

func (t outpostTables) Counters(ctx context.Context) (map[Family]RuleCounters, error) {
	a, err := t.ask(ctx, nil, "counters")
	if err != nil {
		return nil, err
	}
	out := map[Family]RuleCounters{}
	for f, name := range familyNames {
		c := a.Counters[name]
		out[Family(f)] = RuleCounters{Packets: c.Packets, Bytes: c.Bytes}
	}
	return out, nil
}

// prefixList appends ps to list, one per line after mark, a single address without its length.
func prefixList(list []byte, mark string, ps []netip.Prefix) []byte {
	if list == nil {
		list = []byte{} // an empty list is still a list
	}
	for _, p := range ps {
		list = append(list, mark...)
		if p.IsSingleIP() {
			list = p.Addr().AppendTo(list)
		} else {
			list = p.AppendTo(list)
		}
		list = append(list, '\n')
	}
	return list
}

// flush empties both tables, where they exist.
func flush(t Tables) error {
	ctx := context.Background()
	return errors.Join(t.Flush(ctx, inet), t.Flush(ctx, inet6))
}
