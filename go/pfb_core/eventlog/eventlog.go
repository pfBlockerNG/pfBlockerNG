// Package eventlog makes Core's logs of security events (#4724): it attributes each firewall event (go/internal/firewall) to the feed,
// the country, the AS and the host names behind it, and is the only writer of the block, permit, match and unified logs. The unified
// log also gets the rows of pfB-DNS's two logs. Each block, permit and match, and each DNSBL block, also goes to the platform's log of
// security events, as fields. On a platform with a journal the firewall events go there instead (journal.go).
package eventlog

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
)

// maxQueued bounds the events, and the rows of pfB-DNS, that wait for the writer: a flood past it loses the newest.
const maxQueued = 10000

const unifiedLog = "unified.log"

// Settings are the user's, as Core's settings/events holds them.
type Settings struct {
	RDNS     bool   // look up the names of the addresses
	ASN      bool   // look up their AS
	ETHeader string // what the name of an ET IQRisk feed holds; "" for none
}

// Config is what a Log works with.
type Config struct {
	LogDir           string
	DBDir, CCDir     string // the published lists, and the countries' ones
	ListsDigest      string // the file that is replaced once the lists in DBDir are published anew
	CountryDB, ASNDB string
	Zone             func() *time.Location // of the rows' time
	Settings         func() Settings
	Security         slog.Handler                                    // the platform's log of security events
	Journal          slog.Handler                                    // takes the firewall events in place of the logs and Security; nil: none
	LookupAddr       func(context.Context, string) ([]string, error) // net.Resolver's
	Logf             func(string, ...any)
}

// Log writes the logs. One goroutine does, until Stop, so that a duplicate's row follows its first.
type Log struct {
	Config
	ctx      context.Context
	cancel   context.CancelFunc
	done     sync.WaitGroup
	security *slog.Logger
	known    atomic.Pointer[platform.Firewall] // the platform's names
	named    chan struct{}                     // closed once the platform's names are there
	nameOnce sync.Once
	stale    atomic.Bool   // the lists may be others than those read last
	gone     atomic.Bool   // the row written last may not be in its log
	kick     chan struct{} // something is queued

	mu     sync.Mutex // guards what is queued
	events []firewall.Event
	rows   []dnsRow
	lost   int

	files sync.Mutex // held while the logs are appended to, or trimmed

	reading sync.Mutex // guards the two below
	lists   *index
	digest  os.FileInfo // ListsDigest, as it was when lists were read

	// the writer's own
	now          Settings // as of the last look
	feeds        *index   // the lists, as of the last look
	country, asn answers
	names        names
	came         *firewall.Event             // the event that came last, but for repeats of it
	last         row                         // the one written last
	out          map[string]*strings.Builder // each log's lines that are not written yet
	failing      map[string]string           // what cannot be read or written, and why, as logged last
}

// arrival is an event, and the one it repeats: itself when it repeats none.
type arrival struct{ event, first *firewall.Event }

// dnsRow is a row of one of pfB-DNS's logs: its line there, and its columns.
type dnsRow struct {
	line    string
	columns []string
}

// Start starts a Log, which works until Stop. Its first row waits for SetNames.
func Start(ctx context.Context, c Config) *Log {
	l := &Log{Config: c, security: slog.New(c.Security), named: make(chan struct{}), kick: make(chan struct{}, 1),
		country: answers{db: geoip.Database{Path: c.CountryDB}, ask: (*geoip.Database).Country},
		asn:     answers{db: geoip.Database{Path: c.ASNDB}, ask: (*geoip.Database).ASN}, names: newNames(c.LookupAddr, c.Logf),
		out: map[string]*strings.Builder{}, failing: map[string]string{}}
	l.ctx, l.cancel = context.WithCancel(ctx)
	l.known.Store(&platform.Firewall{})
	l.done.Go(func() {
		select {
		case <-l.named:
		case <-l.ctx.Done():
		}
		l.write()
	})
	return l
}

// Stop writes what is queued, an event that waits for a name without it, and ends the Log.
func (l *Log) Stop() {
	l.cancel()
	l.done.Wait()
}

// Events takes the events over: it does not wait for their rows.
func (l *Log) Events(events []firewall.Event) {
	l.queue(func() {
		taken := min(len(events), maxQueued-len(l.events))
		l.events = append(l.events, events[:taken]...)
		l.lost += len(events) - taken
	})
}

// DNSRow takes a row of one of pfB-DNS's logs over. It never waits: a query does.
func (l *Log) DNSRow(line string, columns []string) {
	l.queue(func() {
		if len(l.rows) < maxQueued {
			l.rows = append(l.rows, dnsRow{line, columns})
		} else {
			l.lost++
		}
	})
}

func (l *Log) queue(add func()) {
	l.mu.Lock()
	add()
	l.mu.Unlock()
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// SetNames gives the platform's names, which the next rows have.
func (l *Log) SetNames(known platform.Firewall) {
	l.known.Store(&known)
	l.nameOnce.Do(func() { close(l.named) })
}

// ListsChanged has the next events read the lists again: an Update ended, and ListsDigest is of the feeds' lists and their
// groups only, not of the countries' lists and the ET IQRisk categories.
func (l *Log) ListsChanged() { l.stale.Store(true) }

// Cleared says that a log was emptied, so the row a repeat counts for may be gone.
func (l *Log) Cleared() { l.gone.Store(true) }

// Hold runs trim, which rewrites the logs, while nothing is appended to them.
func (l *Log) Hold(trim func() error) error {
	l.files.Lock()
	defer l.files.Unlock()
	return trim()
}

// write is the writer.
func (l *Log) write() {
	defer l.country.close()
	defer l.asn.close()
	for ended := false; !ended; {
		contain.Do(l.Logf, "the event log", func() { ended = l.step() })
		contain.Do(l.Logf, "the event log", l.flush) // also the rows made before a panic: the next repeat counts for one
	}
}

// step makes the rows of what came since the step before, and reports whether that was the last.
func (l *Log) step() (last bool) {
	select {
	case <-l.ctx.Done():
		l.take()
		waited := l.names.giveUp()
		if len(waited) > 0 {
			l.look()
		}
		for _, a := range waited {
			l.event(a, unknown)
		}
		last = true
	case a := <-l.names.answers:
		name, waited := l.names.answer(a, time.Now())
		l.look()
		for _, a := range waited {
			l.event(a, name)
		}
	case <-l.kick:
		l.take()
	}
	return last
}

// look has the next events use the settings and the files that are there now. It runs once for the events that came together, and after
// they were taken: one that comes after an Update published its files never gets the earlier ones (#5161).
func (l *Log) look() {
	l.now, l.feeds = l.Settings(), l.index()
	l.country.refresh()
	if l.now.ASN {
		l.asn.refresh()
	} else {
		l.asn.close()
	}
}

// take writes what is queued, but for the events whose host's name is looked up first.
func (l *Log) take() {
	l.mu.Lock()
	events, rows, lost := l.events, l.rows, l.lost
	l.events, l.rows, l.lost = nil, nil, 0
	l.mu.Unlock()
	if lost > 0 {
		l.Logf("%d security events came faster than they can be logged, and are lost", lost)
	}
	if len(events) > 0 { // pfB-DNS's rows come one by one, and need none of it
		l.look()
	}
	for _, e := range events {
		if l.came == nil || !repeats(&e, l.came) {
			l.came = &e
		}
		a, name := arrival{&e, l.came}, unknown
		if l.now.RDNS {
			host, _ := listed(&e)
			var ok bool
			if name, ok = l.names.name(l.ctx, host, a, time.Now()); !ok {
				continue // its name's answer writes it
			}
		}
		l.event(a, name)
	}
	for _, r := range rows {
		l.append(unifiedLog, r.line)
		if r.columns[0] == dnsblRow && l.security.Enabled(l.ctx, slog.LevelInfo) { // else its fields are made for nothing
			l.security.LogAttrs(l.ctx, slog.LevelInfo, "DNSBL blocked a name", dnsblFields(r.columns)...)
		}
	}
}

// event writes a's row, its host named name. A repeat reuses the event's fields with its own time and mark, and has no row in the
// unified log. A repeat whose event's row is not the last one, as that of an event that waited for its name came between or the log was cleared, is
// written as an event: whoever reads a log counts a repeat for the row above it.
func (l *Log) event(a arrival, name string) {
	same := l.last.of == a.first
	if l.Journal != nil { // its entries stand alone: a repeat's has its own values, as it can be of another interface, and needs no row above it
		l.last = l.attribute(a.event, name)
		l.last.of = a.first
		l.toJournal(a.event, same)
		return
	}
	repeat, mark := !l.gone.Swap(false) && same, ",+"
	if !repeat {
		l.last = l.attribute(a.event, name)
		l.last.of = a.first
	}
	if repeat {
		mark = ",-"
	}
	line := a.event.Time.In(l.Zone()).Format(time.DateTime) + "," + l.last.line + mark
	if !repeat {
		l.append(unifiedLog, words[a.event.Action].unified+","+line)
	}
	l.append(words[a.event.Action].log, line)
	if l.security.Enabled(l.ctx, slog.LevelInfo) {
		l.security.LogAttrs(l.ctx, slog.LevelInfo, "a firewall rule logged a packet", l.last.fields(a.event, repeat)...)
	}
}

// index is the lists as they are published now.
func (l *Log) index() *index {
	l.reading.Lock()
	defer l.reading.Unlock()
	now, _ := os.Stat(l.ListsDigest) // nil: none is published
	same := now == nil && l.digest == nil || now != nil && l.digest != nil && os.SameFile(now, l.digest) && now.ModTime().Equal(l.digest.ModTime())
	if l.stale.Swap(false) || l.lists == nil || !same {
		l.lists, l.digest = loadIndex(l.DBDir, l.CCDir, l.Logf), now
	}
	return l.lists
}

// attribute is e's row.
func (l *Log) attribute(e *firewall.Event, name string) row {
	known := l.known.Load()
	host, other := listed(e)
	r := row{of: e, dir: "out", iface: known.Interfaces[e.Interface], proto: protocol(e), name: name, asn: asnOff, feed: feedless[e.Rule.List], entry: unknown}
	if e.Rule.Side == firewall.Source {
		r.dir = "in"
	}
	if r.iface == "" {
		r.iface = e.Interface
	}
	if r.feed == "" {
		r.feed, r.entry, r.reputation = l.feeds.attribute(e.Action, e.Rule.List, l.now.ETHeader, host)
	}
	country, err := l.country.of(host)
	l.report("the GeoIP database", noDatabase(err))
	if r.country = country; country == "" {
		r.country = unknownCountry
	}
	if l.now.ASN {
		r.as, err = l.asn.of(host)
		l.report("the ASN database", noDatabase(err))
		r.asn = asText(r.as)
	}
	r.client = client(e, other, known.Clients)
	if l.Journal == nil {
		r.render(e)
	}
	return r
}

func (l *Log) append(log, line string) {
	b := l.out[log]
	if b == nil {
		b = &strings.Builder{}
		l.out[log] = b
	}
	b.WriteString(line)
	b.WriteByte('\n')
}

// flush appends the lines made to their logs. A log is opened each time, as anything may replace its file.
func (l *Log) flush() {
	l.files.Lock()
	defer l.files.Unlock()
	for log, lines := range l.out {
		delete(l.out, log)
		f, err := os.OpenFile(filepath.Join(l.LogDir, log), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err == nil {
			_, err = f.WriteString(lines.String())
			err = errors.Join(err, f.Close())
		}
		l.report(log, err)
		if err != nil {
			l.gone.Store(true)
		}
	}
}

// noDatabase is a lookup's error but for a database that is not there: the user set none up.
func noDatabase(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// report logs that what cannot be used, once until why changes.
func (l *Log) report(what string, err error) {
	why := ""
	if err != nil {
		why = err.Error()
	}
	if l.failing[what] != why {
		l.failing[what] = why
		if why != "" {
			l.Logf("the firewall events cannot use %s: %s", what, why)
		}
	}
}
