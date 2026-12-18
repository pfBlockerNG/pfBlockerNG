//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// killListed ends the connections that have an address in one of the request's sets, as their files hold them: what was loaded last,
// without the addresses unlocked since. An address that the request exempts, or that is in a network of the platform's own interfaces,
// ends none. A set that cannot be read does not stop the others.
func (s *server) killListed(ctx context.Context, request []byte) (ended int, err error) {
	sets, exempt, err := killRequest(request)
	if err != nil {
		return 0, fmt.Errorf("refused: %w", err)
	}
	own, err := s.own()
	if err != nil {
		return 0, fmt.Errorf("cannot read the networks of the platform's interfaces: %w", err)
	}
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok {
			ip, _ := netip.AddrFromSlice(n.IP)
			p := hostPrefix(ip)
			if bits, _ := n.Mask.Size(); bits > 0 { // a mask of 0 would exempt every address
				p = netip.PrefixFrom(p.Addr(), bits).Masked()
			}
			exempt = append(exempt, p)
		}
	}

	seen := map[netip.Addr]bool{} // each address that has a connection; a read done again only adds to it
	if _, err := readConnections(ctx, s.flows, func(a netip.Addr) bool { seen[a] = true; return false }); err != nil {
		return 0, err
	}
	open := slices.SortedFunc(maps.Keys(seen), netip.Addr.Compare)
	listed, exempted := make([]bool, len(open)), make([]bool, len(open))
	mark := func(in []bool, p netip.Prefix) {
		for i, _ := slices.BinarySearchFunc(open, p.Addr(), netip.Addr.Compare); i < len(open) && p.Contains(open[i]); i++ {
			in[i] = true
		}
	}
	for _, p := range exempt {
		mark(exempted, p)
	}
	var failed []error
	for _, set := range sets {
		if err := eachMember(ctx, filepath.Join(s.dir, set), func(p netip.Prefix) { mark(listed, p) }); err != nil {
			failed = append(failed, fmt.Errorf("cannot test the set %s: %w", set, err))
		}
	}
	end := map[netip.Addr]bool{}
	for i, a := range open {
		if listed[i] && !exempted[i] {
			end[a] = true
		}
	}
	if len(end) > 0 {
		ended, err = endConnections(ctx, s.flows, end)
	}
	return ended, errors.Join(append(failed, err)...)
}

// killRequest reads the lines of a kill-listed request: "set <id>", a firewall set by its resource id, and "exempt <address or
// prefix>". Any other line refuses the whole request.
func killRequest(request []byte) (sets []string, exempt []netip.Prefix, err error) {
	for line := range strings.Lines(string(request)) {
		line = strings.TrimSuffix(line, "\n")
		kind, value, _ := strings.Cut(line, " ")
		set, isSet := apply.Alias(value)
		p, isPrefix := prefix(value)
		switch {
		case kind == "set" && isSet:
			sets = append(sets, set)
		case kind == "exempt" && isPrefix:
			exempt = append(exempt, p)
		default:
			return nil, nil, fmt.Errorf("the line %s names no set by its id and no exempt address or prefix", quote(line))
		}
	}
	return sets, exempt, nil
}

// eachMember gives each address and prefix of the set file at path to member, line by line: the file can hold millions.
func eachMember(ctx context.Context, path string, member func(netip.Prefix)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		p, ok := prefix(lines.Text())
		if !ok {
			return fmt.Errorf("%s is no address or prefix", quote(lines.Text()))
		}
		member(p)
	}
	return lines.Err()
}

// prefix reads an address, as the prefix that holds it alone, or a prefix.
func prefix(text string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(text); err == nil {
		return hostPrefix(a), a.Zone() == ""
	}
	p, err := netip.ParsePrefix(text)
	return p.Masked(), err == nil
}

func hostPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen())
}
