package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// tableOf maps the address families Core names to the CrowdSec bouncer's tables, which the generated rules name
// (pfblockerng_crowdsec.inc): a request for any other is refused.
var tableOf = map[string]string{"v4": "crowdsec_v4", "v6": "crowdsec_v6"}

// families is tableOf's keys, in answer order.
var families = []string{"v4", "v6"}

// pfTables serves the tables requests (#4303) with pfctl. Each request runs alone, in arrival order (serveJobs).
type pfTables struct {
	run    func(ctx context.Context, args ...string) ([]byte, error) // pfctl with args: its stdout
	pfctl  string                                                    // checked before each request, with device
	device string
	tmpDir string // where the address files go; "" is os.TempDir()
}

// pf is the Outpost's own: /sbin/pfctl, each run under a minute.
var pf = &pfTables{run: runPfctl("/sbin/pfctl", time.Minute), pfctl: "/sbin/pfctl", device: "/dev/pf"}

// tablesTurn queues the tables requests: one at a time, in arrival order, so a flush Core sends after it stopped the
// bouncer never runs before a load the bouncer sent first.
var tablesTurn turn

// answerTables answers a tables request on its control channel.
func answerTables(j link.Job, ctrl *net.UnixConn, files []*os.File, p *pfTables, logf func(string, ...any)) {
	defer ctrl.Close()
	defer closeAll(files)
	a := p.serve(context.Background(), j, files)
	if err := link.WriteTables(ctrl, a); err != nil {
		logf("cannot answer the tables request %q: %v", j.Args, err)
	}
}

// serve runs one tables request: Args are its operation, then a family where it takes one, then the size of its list (fd 0)
// where it takes one. Anything else is refused.
func (p *pfTables) serve(ctx context.Context, j link.Job, files []*os.File) link.TablesAnswer {
	a, err := p.do(ctx, j, files)
	if err != nil {
		return link.TablesAnswer{Err: err.Error()}
	}
	return a
}

// operations are the tables operations and their arguments: f a family, l the size of the list that is the request's fd 0.
var operations = map[string]string{"counts": "", "counters": "", "ensure": "f", "flush": "f", "replace": "fl", "patch": "fl", "kill": "l"}

func (p *pfTables) do(ctx context.Context, j link.Job, files []*os.File) (link.TablesAnswer, error) {
	var none link.TablesAnswer
	if len(j.Args) == 0 || len(j.Env) > 0 {
		return none, errors.New("refused: a tables request names its operation and carries no environment")
	}
	op, args := j.Args[0], j.Args[1:]
	shape, ok := operations[op]
	if !ok {
		return none, fmt.Errorf("refused: no tables operation is named %q", op)
	}
	lists := strings.Count(shape, "l")
	if len(args) != len(shape) || len(files) != lists {
		return none, fmt.Errorf("refused: the %s operation takes %d arguments and %d descriptors", op, len(shape), lists)
	}
	var table, fam string
	if strings.HasPrefix(shape, "f") {
		fam = args[0]
		if table, ok = tableOf[fam]; !ok {
			return none, fmt.Errorf("refused: no family is named %q", fam)
		}
	}
	var list []byte
	if lists > 0 {
		var err error
		if list, err = link.ReadList(files[0], args[len(args)-1]); err != nil {
			return none, fmt.Errorf("refused: %w", err)
		}
	}
	if err := preflight(p.pfctl, p.device); err != nil {
		if op == "flush" {
			return none, nil // no pf: no table to empty
		}
		return none, err
	}
	switch op {
	case "counts":
		have, err := p.tables(ctx)
		if err != nil {
			return none, err
		}
		a := link.TablesAnswer{Counts: map[string]link.TableCount{}}
		for _, f := range families {
			n, exists := have[tableOf[f]]
			a.Counts[f] = link.TableCount{N: n, Exists: exists}
		}
		return a, nil
	case "counters":
		out, err := p.run(ctx, "-v", "-s", "rules")
		if err != nil {
			return none, err
		}
		sums := parseCounters(out)
		a := link.TablesAnswer{Counters: map[string]link.RuleCounters{}}
		for _, f := range families {
			a.Counters[f] = sums[tableOf[f]]
		}
		return a, nil
	case "ensure": // persistent and empty when it does not exist; a no-op when it does
		_, err := p.run(ctx, "-t", table, "-T", "add", "-f", "/dev/null")
		return none, err
	case "flush":
		have, err := p.tables(ctx)
		if _, exists := have[table]; err != nil || !exists {
			return none, err
		}
		_, err = p.run(ctx, "-t", table, "-T", "flush")
		return none, err
	case "replace":
		all, err := prefixes(list, fam, false)
		if err != nil {
			return none, err
		}
		return none, p.load(ctx, table, "replace", all[0])
	case "patch":
		change, err := prefixes(list, fam, true)
		if err != nil {
			return none, err
		}
		var errs []error
		if len(change[1]) > 0 {
			errs = append(errs, p.load(ctx, table, "delete", change[1]))
		}
		if len(change[0]) > 0 {
			errs = append(errs, p.load(ctx, table, "add", change[0]))
		}
		return none, errors.Join(errs...)
	}
	addrs, err := addresses(list)
	if err != nil {
		return none, err
	}
	return none, p.killStates(ctx, addrs)
}

// prefixes reads a list of fam's addresses and prefixes, one per line, in pfctl's form. With patch, each line starts with +
// (add: the first list) or - (delete: the second). Anything else refuses the whole list.
func prefixes(list []byte, fam string, patch bool) ([2][]string, error) {
	var out [2][]string
	for _, line := range strings.Split(strings.TrimSuffix(string(list), "\n"), "\n") {
		if line == "" && len(list) == 0 {
			break
		}
		which, value := 0, line
		if patch {
			switch {
			case strings.HasPrefix(line, "+"):
				value = line[1:]
			case strings.HasPrefix(line, "-"):
				which, value = 1, line[1:]
			default:
				return out, fmt.Errorf("refused: a patch line %q is neither + nor -", line)
			}
		}
		p, err := netip.ParsePrefix(value)
		if err != nil {
			a, aerr := netip.ParseAddr(value)
			if aerr != nil || a.Zone() != "" {
				return out, fmt.Errorf("refused: %q is no address or prefix", value)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is6() != (fam == "v6") || p.Addr().Is4In6() {
			return out, fmt.Errorf("refused: %q is not of family %s", value, fam)
		}
		if p = p.Masked(); p.IsSingleIP() {
			out[which] = append(out[which], p.Addr().String())
		} else {
			out[which] = append(out[which], p.String())
		}
	}
	return out, nil
}

// addresses reads a list of single addresses, one per line.
func addresses(list []byte) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, line := range strings.Split(strings.TrimSuffix(string(list), "\n"), "\n") {
		if line == "" && len(list) == 0 {
			break
		}
		a, err := netip.ParseAddr(line)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("refused: %q is no address", line)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// runPfctl runs pfctl at path, never through a shell, each run under timeout.
func runPfctl(path string, timeout time.Duration) func(context.Context, ...string) ([]byte, error) {
	return func(ctx context.Context, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return stdout.Bytes(), fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return stdout.Bytes(), nil
	}
}

// load runs `pfctl -t <table> -T <op> -f <file>` with the addresses in a mode-0600 file that is removed afterwards.
func (p *pfTables) load(ctx context.Context, table, op string, addrs []string) error {
	f, err := os.CreateTemp(p.tmpDir, "pfb_crowdsec-*.txt")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name) // os.CreateTemp made it mode 0600
	w := bufio.NewWriter(f)
	for _, a := range addrs {
		w.WriteString(a)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = p.run(ctx, "-t", table, "-T", op, "-f", name)
	return err
}

// tables returns each table's address count. A pfctl that fails is an error, never a table missing.
func (p *pfTables) tables(ctx context.Context) (map[string]int, error) {
	out, err := p.run(ctx, "-vvs", "Tables")
	if err != nil {
		return nil, err
	}
	return parseTables(out), nil
}

// parseTables reads `pfctl -vvs Tables`: a `<flags>\t<name>[\t<anchor>]` line per table, then indented statistics.
// Tables in anchors are ignored. pfctl lists only tables that exist.
func parseTables(out []byte) map[string]int {
	tables := map[string]int{}
	current := ""
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		if line[0] == '\t' || line[0] == ' ' {
			rest, found := strings.CutPrefix(strings.TrimSpace(line), "Addresses:")
			if n, err := strconv.Atoi(strings.TrimSpace(rest)); found && err == nil && current != "" {
				tables[current] = n
			}
			continue
		}
		current = ""
		fields := strings.Split(line, "\t")
		if len(fields) != 2 || len(fields[0]) != 7 || strings.Trim(fields[0], "-cpairhC") != "" || fields[1] == "" {
			continue
		}
		current = fields[1]
		tables[current] = 0
	}
	return tables
}

// killStates kills the states from and to each address that has any, as the official bouncer does, reading the states once.
func (p *pfTables) killStates(ctx context.Context, addrs []netip.Addr) error {
	out, err := p.run(ctx, "-s", "states")
	if err != nil {
		return err
	}
	states := parseStates(out)
	var errs []error
	for _, addr := range addrs {
		if !states[addr] {
			continue
		}
		everywhere := "0.0.0.0/0"
		if addr.Is6() {
			everywhere = "::/0"
		}
		if _, err := p.run(ctx, "-k", addr.String()); err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := p.run(ctx, "-k", everywhere, "-k", addr.String()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// parseStates collects every address in `pfctl -s states`: `a.b.c.d:port`, `v6[port]`, portless addresses, and
// NAT translations in parentheses.
func parseStates(out []byte) map[netip.Addr]bool {
	addrs := map[netip.Addr]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		for i := 2; i < len(fields); i++ {
			if a, ok := stateAddr(strings.Trim(fields[i], "()")); ok {
				addrs[a] = true
			}
		}
	}
	return addrs
}

func stateAddr(s string) (netip.Addr, bool) {
	if i := strings.IndexByte(s, '['); i >= 0 {
		s = s[:i]
	} else if strings.Count(s, ":") == 1 {
		s = s[:strings.IndexByte(s, ':')]
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

var (
	inboundRule  = regexp.MustCompile(`^block .* from <([^ >]+)> .* label "`)
	ruleCounters = regexp.MustCompile(`Packets:\s*(\d+)\s+Bytes:\s*(\d+)`)
)

// parseCounters sums the packet and byte counters of each bouncer table's inbound block rules in `pfctl -v -s rules`
// (pf expands a rule naming several interfaces into one rule per interface).
func parseCounters(out []byte) map[string]link.RuleCounters {
	sums := map[string]link.RuleCounters{}
	lines := strings.Split(string(out), "\n")
	for i := 0; i+1 < len(lines); i++ {
		m := inboundRule.FindStringSubmatch(lines[i])
		if m == nil || m[1] != tableOf["v4"] && m[1] != tableOf["v6"] {
			continue
		}
		c := ruleCounters.FindStringSubmatch(lines[i+1])
		if c == nil {
			continue
		}
		packets, perr := strconv.ParseUint(c[1], 10, 64)
		octets, berr := strconv.ParseUint(c[2], 10, 64)
		if perr != nil || berr != nil {
			continue
		}
		sum := sums[m[1]]
		sum.Packets += packets
		sum.Bytes += octets
		sums[m[1]] = sum
	}
	return sums
}

// preflight checks for an executable pfctl and the pf device.
func preflight(pfctl, device string) error {
	info, err := os.Stat(pfctl)
	if err != nil {
		return fmt.Errorf("%s: %w", pfctl, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not an executable file", pfctl)
	}
	if _, err := os.Stat(device); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s does not exist: pf is not available", device)
		}
		return fmt.Errorf("%s: %w", device, err)
	}
	return nil
}
