package feedfetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

const (
	whoisBudget = 1800 * time.Second // the whole batch, whoisbatchtimeout's default
	whoisLookup = 30 * time.Second   // one lookup at most
	asnMissing  = "Database ASN [ asn.mmdb ] not found. Enter the token of the ASN provider on the IP page."
)

// WhoisRequest is one Domain/AS list as whoisconvert() receives it.
type WhoisRequest struct {
	List   string        // entries separated by a comma or a newline: a domain (it has a dot) or an AS number; blank entries are skipped
	IPv6   bool          // the list's family (vtype _v6): AAAA lookups and IPv6 networks, else A and IPv4
	Budget time.Duration // the whole batch; zero is 1800 s (see WhoisBudget)
}

// WhoisResult is the outcome of Whois.
type WhoisResult struct {
	Found    bool     // at least one entry resolved: the published copy holds this run's entries
	Failed   bool     // the ".fail" marker was left: an entry failed or the batch ran out of time
	Log      string   // what whoisconvert() prints to the update log
	ErrorLog []string // the lines it also appends to error.log
	Reason   string   // set when the run was abandoned or a file could not be written; the published copy is not half-written
	// NoPrefixes are the AS entries ("AS<n>") asn.mmdb lists with no network of the list's family: each resolved to nothing,
	// which is information, never a failure (issue #4473).
	NoPrefixes []string
	// NoPrefixesOnly is true when every entry resolved and each was such an AS: the published copy is then the empty one
	// because the batch knows the list holds nothing, not because nothing resolved.
	NoPrefixesOnly bool
}

// WhoisBudget is the whoisbatchtimeout override as whoisconvert() reads it: whole seconds, digits only (leading zeros
// allowed) and above zero. Anything else is the default: empty, signed, spaced, zero, or past the largest integer the
// shell's test reads.
func WhoisBudget(override string) time.Duration {
	n, err := strconv.ParseInt(override, 10, 64)
	if err != nil || n <= 0 || !allIn(override, "0123456789") {
		return whoisBudget
	}
	if n > math.MaxInt64/int64(time.Second) {
		return math.MaxInt64
	}
	return time.Duration(n) * time.Second
}

// Whois is whoisconvert() in Core: it resolves a feed's Domain/AS list into the published copy ".orig". Every entry that
// resolves is kept, in order, whatever fails around it; a copy is never left half-built. Nothing resolving keeps the
// previous copy, or writes an empty one (one newline) when there is none. A failed entry, or a batch that ran out of
// time, leaves the ".fail" marker. An AS that asn.mmdb lists with no network of the family resolves to nothing and never
// fails, where whoisconvert() failed it (issue #4473). A write over a copy drops its digest sidecars, which whoisconvert()
// leaves behind (a deliberate divergence: they would describe bytes the copy no longer holds). A cancelled ctx abandons
// the run with every file untouched.
func (f *Fetcher) Whois(ctx context.Context, feed Feed, req WhoisRequest) WhoisResult {
	if !feed.valid() {
		return WhoisResult{Reason: "invalid feed name"}
	}
	now := f.Now
	if now == nil {
		now = time.Now
	}
	budget := req.Budget
	if budget <= 0 {
		budget = whoisBudget
	}
	start := now()
	b := &whoisBatch{f: f, ctx: ctx, ipv6: req.IPv6, started: start, now: now, budget: budget, name: feed.Name}
	b.log.WriteString("\n")
	expired := false
	// whoisconvert() turns the commas into newlines and reads a line per entry: both separate.
	for _, entry := range strings.FieldsFunc(req.List, func(r rune) bool { return r == ',' || r == '\n' }) {
		if ctx.Err() != nil {
			break
		}
		left := budget - now().Sub(start)
		if left <= 0 {
			expired = true
			break
		}
		if strings.Contains(entry, ".") {
			b.domain(entry, min(left, whoisLookup))
		} else {
			b.asn(entry)
		}
	}
	if err := ctx.Err(); err != nil {
		return WhoisResult{Reason: err.Error()}
	}
	if expired {
		b.errorLine(fmt.Sprintf("WHOIS batch [ %s ] TIMED OUT after %ds total; remaining Domain/AS entries skipped",
			feed.Name, int64(budget/time.Second)))
		b.failed = true
	}
	return b.publish(feed)
}

// whoisBatch is one Whois run's state.
type whoisBatch struct {
	f          *Fetcher
	ctx        context.Context
	ipv6       bool
	started    time.Time
	collected  bytes.Buffer // the new published copy
	log        strings.Builder
	errorLog   []string
	noPrefixes []string
	failed     bool
	now        func() time.Time
	budget     time.Duration // the whole batch
	name       string        // the feed's, for the timeout line
}

// errorLine is a line for both the update log and error.log.
func (b *whoisBatch) errorLine(line string) {
	b.errorLog = append(b.errorLog, line)
	b.log.WriteString(line + "\n")
}

// domain looks the host up for the batch's family; only addresses of that family are kept.
func (b *whoisBatch) domain(host string, limit time.Duration) {
	network := "ip4"
	if b.ipv6 {
		network = "ip6"
	}
	fmt.Fprintf(&b.log, "  Collecting host IP: %s", host)
	ctx, cancel := context.WithTimeout(b.ctx, limit)
	addrs, err := b.f.lookup(ctx, network, host)
	cancel()
	var lines strings.Builder
	if err == nil {
		for _, a := range addrs {
			if (b.ipv6 && a.Is6()) || (!b.ipv6 && a.Is4()) {
				lines.WriteString(a.String() + "\n")
			}
		}
	}
	if lines.Len() == 0 {
		fmt.Fprintf(&b.log, "... Failed to resolve host [ %s ]", host)
		b.failed = true
		return
	}
	fmt.Fprintf(&b.collected, "### Domain: %s ###\n%s", host, lines.String())
	b.log.WriteString("... completed\n")
}

// asn takes the AS's networks of the batch's family from asn.mmdb, trying the first-use download when it is missing.
func (b *whoisBatch) asn(entry string) {
	ok := false
	if !regularFile(b.f.ASNDB) && b.f.EnsureASN != nil {
		fmt.Fprintf(&b.log, "Downloading [ ASN database ] [ %s ]", b.started.Format("2006-01-02 15:04:05"))
		b.f.EnsureASN(b.ctx)
		b.log.WriteString("... completed")
	}
	if !regularFile(b.f.ASNDB) {
		b.errorLine(asnMissing)
	} else {
		// whoisconvert() deletes every A and S, wherever they stand (tr -d), before it asks for digits.
		number := strings.Map(func(r rune) rune {
			if strings.ContainsRune("AaSs", r) {
				return -1
			}
			return r
		}, entry)
		fmt.Fprintf(&b.log, "  Collecting ASN: AS%s", number)
		if number == "" || !allIn(number, "0123456789") {
			fmt.Fprintf(&b.log, "... Invalid ASN [ %s ]", entry)
			b.failed = true
			return
		}
		networks, known := b.f.asnNetworks("AS"+number, b.ipv6)
		if len(networks) == 0 && known {
			family := "IPv4"
			if b.ipv6 {
				family = "IPv6"
			}
			fmt.Fprintf(&b.log, "... No %s prefixes for this AS", family)
			b.noPrefixes = append(b.noPrefixes, "AS"+number) // resolved only when nothing fails beside it (see publish)
			// An AS with no prefix of the family read past the budget resolves nothing: the batch ran out of time, as
			// whoisconvert() failed that AS whenever it ended (issue #4473).
			if b.now().Sub(b.started) >= b.budget {
				b.errorLine(fmt.Sprintf("WHOIS batch [ %s ] TIMED OUT after %ds total; AS%s was read past it",
					b.name, int64(b.budget/time.Second), number))
				b.failed = true
			}
			return
		}
		b.collected.Write(networks)
		ok = len(networks) > 0
	}
	if !ok {
		b.log.WriteString("... Failed to collect ASN")
		b.failed = true
	}
}

// asnMap is the networks of every AS of an ASN database, kept while it is the same file. A run asks for many ASes, and a database answers
// for one only by being read whole.
type asnMap struct {
	mu       sync.Mutex
	file     os.FileInfo           // the database it was made of; nil: none yet
	networks map[string]*[2][]byte // by AS ("AS64500"), its IPv4 and its IPv6 networks, one a line
}

// asnNetworks are the networks of asn ("AS64500") and of one family, one a line, in the ASN database. known is whether the database has the
// AS at all, whatever the family. A database that cannot be read whole knows nothing.
func (f *Fetcher) asnNetworks(asn string, ipv6 bool) (networks []byte, known bool) {
	m := &f.asns
	m.mu.Lock()
	defer m.mu.Unlock()
	now, err := os.Stat(f.ASNDB)
	if err != nil {
		return nil, false
	}
	if m.file == nil || !os.SameFile(now, m.file) || !now.ModTime().Equal(m.file.ModTime()) || now.Size() != m.file.Size() {
		m.file, m.networks = now, map[string]*[2][]byte{}
		if geoip.EachASNetwork(f.ASNDB, func(asn, _ string, network netip.Prefix) {
			of := m.networks[asn]
			if of == nil {
				of = &[2][]byte{}
				m.networks[asn] = of
			}
			lines := &of[0]
			if network.Addr().Is6() {
				lines = &of[1]
			}
			*lines = append(network.AppendTo(*lines), '\n')
		}) != nil {
			m.networks = nil
		}
	}
	of := m.networks[asn]
	if of == nil {
		return nil, false
	}
	if ipv6 {
		return of[1], true
	}
	return of[0], true
}

// publish writes the batch's outcome: the failure marker, then the published copy (or the previous one back).
func (b *whoisBatch) publish(feed Feed) WhoisResult {
	// Every resolved address or network is in the copy. ASes with no prefix of the family resolve the list empty only when no
	// entry failed; beside failures alone they resolve nothing, so the previous copy stays (issue #4473).
	onlyNoPrefixes := b.collected.Len() == 0 && len(b.noPrefixes) > 0 && !b.failed
	found := b.collected.Len() > 0 || onlyNoPrefixes
	res := WhoisResult{Found: found, Failed: b.failed, ErrorLog: b.errorLog, NoPrefixes: b.noPrefixes,
		NoPrefixesOnly: onlyNoPrefixes}
	orig, bk := feed.path(".orig"), feed.path(".bk")
	fail := func(reason string, err error) {
		if res.Reason == "" {
			res.Reason = reason + ": " + err.Error()
		}
	}
	if b.failed {
		if err := touch(feed.path(".fail")); err != nil {
			fail("failure marker could not be written", err)
		}
	}
	// Every outcome but keeping the existing copy replaces ".orig", and the digests of the copy it replaces go first.
	if found || !regularFile(orig) {
		if err := dropDigests(feed); err != nil {
			res.Found, res.NoPrefixesOnly = false, false
			fail("published copy could not be replaced", err) // the previous copy, or its backup, stays
			res.Log = b.log.String()
			return res
		}
	}
	switch {
	case found:
		if onlyNoPrefixes {
			b.collected.WriteString("\n") // the empty copy
		}
		if err := writeAtomic(orig, b.collected.Bytes()); err != nil {
			res.Found, res.NoPrefixesOnly = false, false
			fail("published copy could not be written", err) // the previous copy, or its backup, stays
		} else {
			os.Remove(bk)
		}
	case regularFile(orig):
		b.log.WriteString("... Restoring previous data\n")
		os.Remove(bk)
	case regularFile(bk):
		b.log.WriteString("... Restoring previous data\n")
		if err := os.Rename(bk, orig); err != nil {
			fail("previous copy could not be restored", err)
		}
	default:
		b.log.WriteString("... Creating empty file\n")
		if err := writeAtomic(orig, []byte("\n")); err != nil {
			fail("empty copy could not be written", err)
		}
	}
	res.Log = b.log.String()
	return res
}

func (f *Fetcher) lookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if f.Lookup != nil {
		return f.Lookup(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// touch creates the file or refreshes its time, as touch(1) does.
func touch(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	now := time.Now()
	return os.Chtimes(path, now, now)
}

// writeAtomic replaces path whole: the bytes are synced under a temporary name first, so a crash leaves the old copy or
// the new one, never part of one.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
