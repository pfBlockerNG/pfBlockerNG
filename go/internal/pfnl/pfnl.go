// Package pfnl reads what FreeBSD's pf has loaded, from the kernel over netlink (#5138): rules with the targets of their translations and
// routes, anchors, and whether a table holds an address; and the routing table's route to an address. It only reads. pf's
// numbers are those of sys/netpfil/pf/pf_nl.h.
package pfnl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"
)

// The kinds of rules, as pf's actions number them.
const (
	Filter = 0
	NAT    = 4
	Binat  = 6
	RDR    = 8
)

// The pools of a rule.
const (
	poolNAT   = 4
	poolRDR   = 8
	poolRoute = 14
)

const (
	cmdGetRules    = 6
	cmdGetStatus   = 11
	cmdGetRule     = 7
	cmdGetAddrs    = 21
	cmdGetAddr     = 22
	cmdGetRulesets = 23
	cmdGetRuleset  = 24
	cmdTestAddrs   = 47
)

// ErrReloaded is for rules that were loaded again while they were read: the caller starts over.
var ErrReloaded = errors.New("pf loaded its rules again")

// Conn asks the kernel one question at a time. It is not for several goroutines at once.
type Conn struct {
	send   func(msg []byte) error
	recv   func() ([]byte, error) // one datagram, valid until the next call
	close  func() error
	family uint16 // of pf's commands
	seq    uint32
}

// Dial needs root: pf refuses other users.
func Dial() (*Conn, error) {
	const netlinkGeneric = 16
	c, err := socket(netlinkGeneric)
	if err != nil {
		return nil, err
	}
	return open(c)
}

func socket(protocol int) (*Conn, error) {
	const afNetlink = 38 // FreeBSD's
	fd, err := syscall.Socket(afNetlink, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	wait := syscall.NsecToTimeval(int64(5 * time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &wait); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	buf := make([]byte, 1<<17)
	return &Conn{
		// The socket is not bound, and the kernel answers on the one that asked.
		send: func(msg []byte) error { _, err := syscall.Write(fd, msg); return err },
		recv: func() ([]byte, error) {
			for {
				if n, err := syscall.Read(fd, buf); err != syscall.EINTR {
					return buf[:max(n, 0)], err
				}
			}
		},
		close: func() error { return syscall.Close(fd) },
	}, nil
}

// open asks for the number of pf's commands, which the kernel gives out when pf loads.
func open(c *Conn) (*Conn, error) {
	const controller, getFamily, attrID, attrName = 16, 3, 1, 2
	a, err := c.ask(controller, getFamily, str(attrName, "pfctl"))
	if err == nil && a.num(attrID) == 0 {
		err = errors.New("no number")
	}
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("pf's netlink commands: %w", err)
	}
	c.family = uint16(a.num(attrID))
	return c, nil
}

func (c *Conn) Close() error { return c.close() }

var le = binary.LittleEndian // every platform of pfSense

// ask sends a question of generic netlink and returns the attributes of the answer.
func (c *Conn) ask(family uint16, cmd byte, body ...[]byte) (attrs, error) {
	const version = 1
	_, a, err := c.exchange(family, family, []byte{cmd, version, 0, 0}, body...)
	return a, err
}

// exchange sends a message of one kind and returns the answer, of the other kind: its header, as long as the question's, and its
// attributes. The kernel may answer and still fail, so it reads to the final status.
func (c *Conn) exchange(ask, reply uint16, header []byte, body ...[]byte) ([]byte, attrs, error) {
	const request, ack = 1, 4
	const kindError, kindDone = 2, 3
	const headerLen, kindAt, seqAt = 16, 4, 8 // of every message: its length, kind, flags, number and port
	c.seq++
	msg := make([]byte, 4, 64) // its length, below
	msg = le.AppendUint16(msg, ask)
	msg = le.AppendUint16(msg, request|ack)
	msg = le.AppendUint32(msg, c.seq)
	msg = le.AppendUint32(msg, 0)
	msg = append(msg, header...)
	msg = append(msg, bytes.Join(body, nil)...)
	le.PutUint32(msg, uint32(len(msg)))
	if err := c.send(msg); err != nil {
		return nil, nil, err
	}
	var head []byte
	var answer attrs
	done := func() ([]byte, attrs, error) {
		if head == nil {
			return nil, nil, errShort
		}
		return head, answer, nil
	}
	for {
		b, err := c.recv()
		if err != nil {
			return nil, nil, err
		}
		if len(b) == 0 {
			return nil, nil, errors.New("the kernel closed the socket")
		}
		for len(b) > 0 {
			if len(b) < headerLen {
				return nil, nil, errShort
			}
			n := int(le.Uint32(b))
			if n < headerLen || n > len(b) {
				return nil, nil, errShort
			}
			kind, body := le.Uint16(b[kindAt:]), b[headerLen:n]
			mine := le.Uint32(b[seqAt:]) == c.seq
			b = b[min(align(n), len(b)):]
			switch {
			case !mine: // of a question given up before
			case kind == kindError:
				if len(body) < 4 {
					return nil, nil, errShort
				}
				if e := le.Uint32(body); e != 0 {
					return nil, nil, syscall.Errno(e)
				}
				return done()
			case kind == kindDone:
				return done()
			case kind == reply:
				if len(body) < len(header) {
					return nil, nil, errShort
				}
				body = bytes.Clone(body)
				if answer, err = parse(body[len(header):]); err != nil {
					return nil, nil, err
				}
				head = body[:len(header)]
			}
		}
	}
}

var errShort = errors.New("a netlink message that is cut off")

// Ruleset is the rules of one kind in one anchor.
type Ruleset struct {
	Anchor string // "" for the main ruleset
	Kind   uint8
	Rules  []Rule
	ticket uint32
}

// Rules reads one ruleset, or gives ErrReloaded when pf loaded it again meanwhile.
func (c *Conn) Rules(anchor string, kind uint8) (*Ruleset, error) {
	const attrAnchor, attrAction, attrNr, attrTicket = 1, 2, 3, 4
	which := [][]byte{str(attrAnchor, anchor), u8(attrAction, kind)}
	a, err := c.ask(c.family, cmdGetRules, which...)
	if err != nil {
		return nil, fmt.Errorf("pf's rules of kind %d in %q: %w", kind, anchor, err)
	}
	rs := &Ruleset{Anchor: anchor, Kind: kind, ticket: uint32(a.num(attrTicket))}
	for i := range uint32(a.num(attrNr)) {
		a, err := c.ask(c.family, cmdGetRule, append(which, u32(attrNr, i), u32(attrTicket, rs.ticket))...)
		if err != nil {
			return nil, fmt.Errorf("pf's rule %d of kind %d in %q: %w", i, kind, anchor, reloaded(err))
		}
		r, err := decodeRule(a)
		if err != nil {
			return nil, fmt.Errorf("pf's rule %d of kind %d in %q: %w", i, kind, anchor, err)
		}
		for _, p := range []struct {
			which uint32
			pool  *Pool
		}{{poolNAT, &r.NAT}, {poolRDR, &r.RDR}, {poolRoute, &r.Route}} {
			if p.pool.Targets, err = c.targets(rs, i, r.Action, p.which); err != nil {
				return nil, fmt.Errorf("the targets of pf's rule %d of kind %d in %q: %w", i, kind, anchor, reloaded(err))
			}
		}
		rs.Rules = append(rs.Rules, r)
	}
	return rs, nil
}

// Current is whether the ruleset is still the one that pf has loaded.
func (c *Conn) Current(rs *Ruleset) (bool, error) {
	const attrAnchor, attrAction, attrTicket = 1, 2, 4
	a, err := c.ask(c.family, cmdGetRules, str(attrAnchor, rs.Anchor), u8(attrAction, rs.Kind))
	return err == nil && uint32(a.num(attrTicket)) == rs.ticket, err
}

// reloaded: pf refuses the ticket of an earlier load as busy.
func reloaded(err error) error {
	if errors.Is(err, syscall.EBUSY) {
		return ErrReloaded
	}
	return err
}

func (c *Conn) targets(rs *Ruleset, rule uint32, action uint8, which uint32) (out []Target, err error) {
	const attrTicket, attrNr, attrRule, attrAction, attrAnchor, attrAddr, attrWhich = 2, 3, 4, 5, 8, 9, 10
	q := [][]byte{u32(attrTicket, rs.ticket), u32(attrRule, rule), u8(attrAction, action), str(attrAnchor, rs.Anchor), u32(attrWhich, which)}
	a, err := c.ask(c.family, cmdGetAddrs, q...)
	if err != nil {
		return nil, err
	}
	for i := range uint32(a.num(attrNr)) {
		a, err := c.ask(c.family, cmdGetAddr, append(q, u32(attrNr, i))...)
		if err != nil {
			return nil, err
		}
		t, err := decodeTarget(a.get(attrAddr))
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// Running is whether pf filters: pfctl -d stops it and keeps its rules.
func (c *Conn) Running() (bool, error) {
	const attrRunning = 2
	a, err := c.ask(c.family, cmdGetStatus)
	if err != nil {
		return false, fmt.Errorf("pf's status: %w", err)
	}
	return a.num(attrRunning) != 0, nil
}

// Anchors is the names of the anchors directly in path, "" for the main ruleset.
func (c *Conn) Anchors(path string) (out []string, err error) {
	const attrPath, attrNr, attrName = 1, 2, 3
	where := str(attrPath, path)
	a, err := c.ask(c.family, cmdGetRulesets, where)
	if err != nil {
		return nil, fmt.Errorf("pf's anchors in %q: %w", path, err)
	}
	n := a.num(attrNr)
	for i := range uint32(n) {
		a, err := c.ask(c.family, cmdGetRuleset, where, u32(attrNr, i))
		if err != nil { // busy: an anchor went since they were counted
			return nil, fmt.Errorf("pf's anchors in %q: %w", path, reloaded(err))
		}
		out = append(out, a.text(attrName))
	}
	if again, err := c.ask(c.family, cmdGetRulesets, where); err != nil {
		return nil, fmt.Errorf("pf's anchors in %q: %w", path, err)
	} else if again.num(attrNr) != n { // one came or went, and moved the others
		return nil, fmt.Errorf("pf's anchors in %q: %w", path, ErrReloaded)
	}
	return out, nil
}

// InTable is whether pf's table of the main ruleset holds the address, and the entry that does. A negated entry gives its prefix and
// false; an older pf names no entry. A table that does not exist is syscall.ESRCH.
func (c *Conn) InTable(table string, addr netip.Addr) (entry netip.Prefix, held bool, err error) {
	const attrTable, attrAddr, attrFlags, tableName = 1, 2, 3, 2
	const answerCount, answerAddr, replace = 4, 6, 0x20 // replace: the answer has the entry instead of the address
	const addrFamily, addrBits, addrNot, addrBytes, addrMatch = 1, 2, 3, 4, 5
	family := uint8(inet)
	if !addr.Is4() {
		family = inet6
	}
	raw := make([]byte, 16)
	copy(raw, addr.AsSlice())
	a, err := c.ask(c.family, cmdTestAddrs, nest(attrTable, str(tableName, table)), u32(attrFlags, replace),
		nest(attrAddr, u8(addrFamily, family), u8(addrBits, uint8(addr.BitLen())), attr(addrBytes, raw)))
	if err != nil {
		return entry, false, fmt.Errorf("pf's table %q: %w", table, err)
	}
	if a.get(answerAddr) == nil && a.get(answerCount) != nil { // a kernel before FreeBSD's f05af59fba69 only counts
		return entry, a.num(answerCount) != 0, nil
	}
	got, err := parse(a.get(answerAddr))
	if err != nil || got == nil {
		return entry, false, fmt.Errorf("pf's table %q: %w", table, errors.Join(err, errShort))
	}
	if got.num(addrMatch) == 0 {
		return entry, false, nil
	}
	ip, ok := got.ip(addrBytes, uint8(got.num(addrFamily)))
	if !ok {
		return entry, false, fmt.Errorf("pf's table %q: %w", table, errShort)
	}
	return netip.PrefixFrom(ip, int(got.num(addrBits))), got.num(addrNot) == 0, nil
}
