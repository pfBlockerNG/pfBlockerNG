//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// zta is the table of pfB-ZTA's pinholes (#5744), the Outpost's own: the platform loads its ruleset again without touching it.
const zta = "inet pfb_zta"

// The packet marks that a rule of the platform or the administrator acts on: a new connection of a protected client has one of
// them from its first packet's forward chains on, and its other mark bits stay as they are.
const markAllowed, markDenied = 0x40000000, 0x80000000

// The sets of zta that hold what is open, by family: open the pairs of client and destination, and sharedTo, which the ID follows, the
// destinations of clients that share.
const open, sharedTo = "open_", "shared_to_"

// setFamilies are the address families as a rule and a set name them.
var setFamilies = []struct {
	name, kind, suffix string
	is4                bool
}{{"ip", "ipv4_addr", "v4", true}, {"ip6", "ipv6_addr", "v6", false}}

// answerPinholes runs one pinholes request and answers it on its control channel.
func (s *server) answerPinholes(j link.Job, ctrl *net.UnixConn, files []*os.File) {
	ctx, cancel := context.WithTimeout(context.Background(), requestWait)
	defer cancel()
	_ = ctrl.SetWriteDeadline(time.Now().Add(requestWait + answerWait))
	if err := link.AnswerPinholes(j, ctrl, files, func(op string, c link.PinholeChange) ([]link.Pinhole, error) {
		if op == link.PinholesList {
			return s.listPinholes(ctx)
		}
		c.ExemptTo = append(c.ExemptTo, networksOf(c.Internal)...)
		return nil, s.runScript(ctx, pinholeScript(op, c, s.logGroup))
	}); err != nil {
		s.logf("cannot answer the pinholes request: %v", err)
	}
}

// networksOf are the networks that the addresses of interfaces are in, now. nftables has no match for them, as pf's (interface:network) is;
// Core asks again when an address changes.
func networksOf(interfaces []string) (networks []netip.Prefix) {
	for _, name := range interfaces {
		i, err := net.InterfaceByName(name)
		if err != nil {
			continue // not there (yet): it has no network
		}
		addresses, _ := i.Addrs()
		for _, a := range addresses {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				networks = append(networks, p.Masked())
			}
		}
	}
	return networks
}

// pinholeScript is the nft script of a replace or a patch, one transaction. Monitor and Enforce log to the NFLOG group logGroup; "": nothing.
func pinholeScript(op string, c link.PinholeChange, logGroup string) string {
	var b strings.Builder
	if op == link.PinholesReplace {
		fmt.Fprintf(&b, "add table %s\ndelete table %s\n", zta, zta)
		if len(c.Interfaces) == 0 {
			return b.String()
		}
		allowed := fmt.Sprintf("meta mark set meta mark & 0x3fffffff | 0x%08x", markAllowed)
		denied := fmt.Sprintf("meta mark & 0x%08x != 0 ", markDenied)
		sets, exempt, last, enforce := "", "", "", ""
		made := map[string]bool{}
		// set makes the set name of the members of networks in each family that has any, and match is a rule for each family in which all of what it
		// matches has members
		set := func(name string, networks []netip.Prefix) {
			for _, f := range setFamilies {
				var members []string
				for _, n := range networks {
					if n.Addr().Is4() == f.is4 {
						members = append(members, n.String())
					}
				}
				if len(members) > 0 {
					made[name+"_"+f.suffix] = true
					sets += fmt.Sprintf("\n\tset %s_%s { type %s; flags interval; auto-merge; elements = { %s }; }", name, f.suffix, f.kind, strings.Join(members, ", "))
				}
			}
		}
		match := func(before, from, to, action string) (rules string) {
			for _, f := range setFamilies {
				rule, all := "\n\t\t"+before, true
				for _, side := range [][2]string{{"saddr", from}, {"daddr", to}} {
					if name := side[1] + "_" + f.suffix; side[1] != "" {
						rule += fmt.Sprintf("%s %s @%s ", f.name, side[0], name)
						all = all && made[name]
					}
				}
				if all {
					rules += rule + action
				}
			}
			return rules
		}
		set("exempt_to", c.ExemptTo)
		set("exempt_from", c.ExemptFrom)
		exempt += match("", "", "exempt_to", allowed) + match("", "exempt_from", "", allowed)
		for i, e := range c.Exempt {
			from, to := fmt.Sprintf("exempt_from_%d", i), fmt.Sprintf("exempt_to_%d", i)
			set(from, e.From)
			set(to, e.To)
			exempt += match("", from, to, allowed)
		}
		for _, s := range c.Shared {
			from := "shared_from_" + s.ID
			set(from, s.From)
			for _, f := range setFamilies {
				made[sharedTo+s.ID+"_"+f.suffix] = true
				sets += fmt.Sprintf("\n\tset %s%s_%s { type %s; flags timeout; }", sharedTo, s.ID, f.suffix, f.kind)
			}
			exempt += match("", from, sharedTo+s.ID, allowed)
		}
		if len(c.Enforce) > 0 {
			// A chain of its own: the platform empties it to suspend Enforce when Core cannot keep running. For TCP only what opens a
			// connection is logged: a late packet of one that is over is denied too.
			if logGroup != "" {
				log := fmt.Sprintf(`log group %s prefix "pfB block %s destination %s"`, logGroup, link.ZTAList, link.ZTAEnforceRule)
				enforce = fmt.Sprintf("\n\t\ttcp flags & (syn | ack) == syn %s\n\t\tmeta l4proto != tcp %s", log, log)
			}
			enforce = fmt.Sprintf("\n\tchain enforce {%s\n\t\tmeta l4proto tcp reject with tcp reset\n\t\treject\n\t}", enforce)
			set("enforce", c.Enforce)
			last = match(denied, "enforce", "", "jump enforce")
		}
		if len(c.Monitor) > 0 && logGroup != "" {
			set("monitor", c.Monitor)
			last += "\n\t\ttcp flags & (syn | ack) != syn return" +
				match(denied, "monitor", "", fmt.Sprintf(`log group %s prefix "pfB match %s destination %s"`, logGroup, link.ZTAList, link.ZTAMonitorRule))
		}
		// The chain comes before the filter chains, which act on the mark. It sees forwarded packets only: what goes to this
		// host itself, DNS to pfB-DNS included, is never marked. A connection that nobody answers stays new to conntrack, which has
		// confirmed it once its first packet was let through: it stays allowed while it lasts, as one with a state in pf does.
		fmt.Fprintf(&b, `table %s {
	set open_v4 { type ipv4_addr . ipv4_addr; flags timeout; }
	set open_v6 { type ipv6_addr . ipv6_addr; flags timeout; }%s%s
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname != { "%s" } return
		ct state != new return
		fib daddr type { broadcast, multicast } return
		ct status confirmed %s return
		meta mark set meta mark & 0x3fffffff | 0x%08x
		ip saddr . ip daddr @open_v4 %s
		ip6 saddr . ip6 daddr @open_v6 %s%s%s
	}
}
`, zta, sets, enforce, strings.Join(c.Interfaces, `", "`), allowed, markDenied, allowed, allowed, exempt, last)
	}
	// An element that is not there cannot be deleted, and one that is there keeps its time when it is added: so each one that
	// closes or opens is added, then deleted.
	var gone []link.Pinhole
	if op == link.PinholesPatch {
		seen := map[link.Pinhole]bool{} // one command cannot delete an element twice
		for _, h := range slices.Concat(c.Close, c.Open) {
			if h.Seconds = 0; !seen[h] {
				seen[h] = true
				gone = append(gone, h)
			}
		}
	}
	elements(&b, "add", gone, "1h")
	elements(&b, "delete", gone, "")
	elements(&b, "add", c.Open, "own")
	return b.String()
}

// elements writes the commands that add or delete holes in their sets, with the time to live timeout:
// "own" is each pinhole's.
func elements(b *strings.Builder, verb string, holes []link.Pinhole, timeout string) {
	of := map[string][]string{} // the elements of each set
	for _, h := range holes {
		set, element := open, fmt.Sprintf("%s . %s", h.Client, h.Destination)
		if h.Shared != "" {
			set, element = sharedTo+h.Shared+"_", h.Destination.String()
		}
		if h.Destination.Is4() {
			set += "v4"
		} else {
			set += "v6"
		}
		if timeout == "own" {
			element += fmt.Sprintf(" timeout %ds", h.Seconds)
		} else if timeout != "" {
			element += " timeout " + timeout
		}
		of[set] = append(of[set], element)
	}
	for _, set := range slices.Sorted(maps.Keys(of)) {
		fmt.Fprintf(b, "%s element %s %s { %s }\n", verb, zta, set, strings.Join(of[set], ", "))
	}
}

// runScript has nft carry out script, all of it or nothing.
func (s *server) runScript(ctx context.Context, script string) error {
	f, err := os.CreateTemp(s.dir, ".pinholes-*.nft") // a file: a script outgrows an argument
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(script)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	out, err := s.runNft(ctx, "-f", f.Name())
	if err != nil {
		reason, _, _ := bytes.Cut(bytes.TrimSpace(out), []byte("\n")) // then the script's lines, with the clients' addresses
		return fmt.Errorf("nft: %v: %s", err, reason)
	}
	return nil
}

// listPinholes is every open pinhole with the time it has left: none without the table.
func (s *server) listPinholes(ctx context.Context) ([]link.Pinhole, error) {
	out, err := s.runNft(ctx, append([]string{"-j", "list", "table"}, strings.Fields(zta)...)...)
	if err != nil {
		if missing(out) {
			return nil, nil
		}
		return nil, fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
	}
	var doc struct {
		Nftables []struct {
			Set struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"` // the other sets have elements of other forms
			} `json:"set"`
		} `json:"nftables"`
	}
	err = json.Unmarshal(out, &doc)
	var all []link.Pinhole
	for _, o := range doc.Nftables {
		id, shared := strings.CutPrefix(o.Set.Name, sharedTo)
		if !shared && !strings.HasPrefix(o.Set.Name, open) {
			continue
		}
		for _, element := range o.Set.Elem {
			var e struct {
				Elem struct {
					Val     json.RawMessage `json:"val"`
					Expires int             `json:"expires"`
				} `json:"elem"`
			}
			if err == nil {
				err = json.Unmarshal(element, &e)
			}
			if err != nil {
				return nil, fmt.Errorf("nft's list of the pinholes does not read: %w", err)
			}
			h := link.Pinhole{Seconds: max(e.Elem.Expires, 1)} // nft cuts a last part of a second to 0
			if shared {
				h.Shared, _, _ = strings.Cut(id, "_")
				err = json.Unmarshal(e.Elem.Val, &h.Destination)
			} else {
				var pair struct {
					Concat [2]netip.Addr `json:"concat"`
				}
				err = json.Unmarshal(e.Elem.Val, &pair)
				h.Client, h.Destination = pair.Concat[0], pair.Concat[1]
			}
			all = append(all, h)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("nft's list of the pinholes does not read: %w", err)
	}
	return all, nil
}
