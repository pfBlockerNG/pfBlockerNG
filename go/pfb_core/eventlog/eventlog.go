// Package eventlog makes Core's logs of security events (#4724): it attributes each firewall event (go/internal/firewall) to the feed,
// the country, the AS and the host names behind it, and is the only writer of the block, permit, match and unified logs. The unified
// log also gets the rows of pfB-DNS's two logs. Each block, permit and match, and each DNSBL block, also goes to the platform's log of
// security events, as fields.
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
)

// maxQueued bounds the events, and the rows of pfB-DNS, that wait for the writer: a flood past it loses the newest.
const maxQueued = 10000

// platformWait bounds a read of the platform's names; a read that fails is tried again platformRetry later.
const platformWait = 15 * time.Second

var platformRetry = 30 * time.Second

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
	CountryDB, ASNDB string
	Zone             func() *time.Location // of the rows' time
	Settings         func() Settings
	Platform         func(context.Context) (platform.Firewall, error) // the platform's names
	Security         slog.Handler                                     // the platform's log of security events
	LookupAddr       func(context.Context, string) ([]string, error)  // net.Resolver's
	Logf             func(string, ...any)
}

// Log writes the logs. One goroutine does, until Stop, so that a duplicate's row follows its first.
type Log struct {
	Config
	ctx      context.Context
	cancel   context.CancelFunc
	done     sync.WaitGroup
	security *slog.Logger
	known    atomic.Pointer[platform.Firewall]
	reread   chan struct{} // the platform's names changed
	kick     chan struct{} // something is queued

	listsMu sync.Mutex // held while the lists are read
	lists   atomic.Pointer[index]

	mu     sync.Mutex // guards what is queued
	events []firewall.Event
	rows   [][]string
	lost   int

	files sync.Mutex // held while the logs are appended to, or trimmed

	// the writer's own
	country, asn geoip.Database
	names        names
	last         row                         // the one written last
	out          map[string]*strings.Builder // each log's lines that are not written yet
	failing      map[string]string           // what cannot be read or written, and why, as logged last
}

// Start starts a Log, which works until Stop.
func Start(ctx context.Context, c Config) *Log {
	l := &Log{Config: c, security: slog.New(c.Security), reread: make(chan struct{}, 1), kick: make(chan struct{}, 1),
		country: geoip.Database{Path: c.CountryDB}, asn: geoip.Database{Path: c.ASNDB}, names: newNames(c.LookupAddr),
		out: map[string]*strings.Builder{}, failing: map[string]string{}}
	l.ctx, l.cancel = context.WithCancel(ctx)
	l.known.Store(&platform.Firewall{})
	ready := make(chan struct{})
	l.done.Go(func() { l.readPlatform(ready) })
	l.done.Go(func() {
		l.ListsChanged()
		select {
		case <-ready: // the first rows have the names too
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

// DNSRow takes a row of one of pfB-DNS's logs over, as its columns. It never waits: a query does.
func (l *Log) DNSRow(columns []string) {
	l.queue(func() {
		if len(l.rows) < maxQueued {
			l.rows = append(l.rows, columns)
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

// ListsChanged has the next event attributed to the lists as they are published now, once it returns.
func (l *Log) ListsChanged() {
	l.listsMu.Lock()
	defer l.listsMu.Unlock()
	l.lists.Store(loadIndex(l.DBDir, l.CCDir, l.Logf))
}

// PlatformChanged has the platform's names read again.
func (l *Log) PlatformChanged() {
	select {
	case l.reread <- struct{}{}:
	default:
	}
}

// Hold runs trim, which rewrites the logs, while nothing is appended to them.
func (l *Log) Hold(trim func() error) error {
	l.files.Lock()
	defer l.files.Unlock()
	return trim()
}

// readPlatform keeps the platform's names; ready is closed once the first read has ended. A read that fails keeps the last names.
func (l *Log) readPlatform(ready chan struct{}) {
	for first := true; ; first = false {
		ctx, cancel := context.WithTimeout(l.ctx, platformWait)
		known, err := l.Platform(ctx)
		cancel()
		var again <-chan time.Time
		switch {
		case l.ctx.Err() != nil:
			return
		case err != nil:
			l.Logf("the firewall events' interface and client names cannot be read, they are read again in %v: %v", platformRetry, err)
			again = time.After(platformRetry)
		default:
			l.known.Store(&known)
		}
		if first {
			close(ready)
		}
		select {
		case <-l.ctx.Done():
			return
		case <-l.reread:
		case <-again:
		}
	}
}

// write is the writer.
func (l *Log) write() {
	defer l.country.Close()
	defer l.asn.Close()
	for {
		select {
		case <-l.ctx.Done():
			l.take()
			for _, e := range l.names.giveUp() {
				l.event(&e, unknown)
			}
			l.flush()
			return
		case a := <-l.names.answers:
			name, waited := l.names.answer(a, time.Now())
			for i := range waited {
				l.event(&waited[i], name)
			}
		case <-l.kick:
			l.take()
		}
		l.flush()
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
	rdns := l.Settings().RDNS
	for i := range events {
		e := &events[i]
		name := unknown
		if rdns && duplicateKey(e) != l.last.key {
			host, _ := listed(e)
			var ok bool
			if name, ok = l.names.name(l.ctx, host, e, time.Now()); !ok {
				continue // its name's answer writes it
			}
		}
		l.event(e, name)
	}
	for _, r := range rows {
		l.append(unifiedLog, csvRow(r))
		if r[0] == dnsblRow {
			l.security.LogAttrs(l.ctx, slog.LevelInfo, "DNSBL blocked a name", dnsblFields(r)...)
		}
	}
}

// event writes e's row, its host named name. One that repeats the last event gets that one's row again, marked, as no event of its own
// in the unified log.
func (l *Log) event(e *firewall.Event, name string) {
	key := duplicateKey(e)
	duplicate := key == l.last.key
	if !duplicate {
		l.last = l.attribute(e, name)
		l.last.key = key
		l.append(unifiedLog, words[e.Action].unified+","+l.last.line+",+")
	}
	mark := ",+"
	if duplicate {
		mark = ",-"
	}
	l.append(words[e.Action].log, l.last.line+mark)
	l.security.LogAttrs(l.ctx, slog.LevelInfo, "a firewall rule logged a packet", l.last.fields(e, duplicate)...)
}

// attribute is e's row.
func (l *Log) attribute(e *firewall.Event, name string) row {
	settings, known := l.Settings(), l.known.Load()
	host, other := listed(e)
	r := row{dir: "out", iface: known.Interfaces[e.Interface], proto: protocol(e), name: name, asn: asnOff, feed: crowdSec}
	if e.Rule.Side == firewall.Source {
		r.dir = "in"
	}
	entry := unknown // CrowdSec's: its decisions are no list of a feed
	if e.Rule.List != "crowdsec_v4" && e.Rule.List != "crowdsec_v6" {
		r.feed, entry = l.lists.Load().attribute(e.Action, e.Rule.List, settings.ETHeader, host)
	}
	country, err := l.country.Country(host.String())
	l.report("the GeoIP database", err)
	if r.country = country; country == "" {
		r.country = unknownCountry
	}
	if settings.ASN {
		blob, err := l.asn.ASN(host.String())
		l.report("the ASN database", err)
		r.asn = asText(blob)
	}
	r.render(e, l.Zone(), entry, client(e, other, known.Clients))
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
		f, err := os.OpenFile(filepath.Join(l.LogDir, log), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err == nil {
			_, err = f.WriteString(lines.String())
			err = errors.Join(err, f.Close())
		}
		l.report(log, err)
	}
	clear(l.out)
}

// report logs that what cannot be used, once until why changes. A database that is not there is none the user set up.
func (l *Log) report(what string, err error) {
	why := ""
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		why = err.Error()
	}
	if l.failing[what] != why {
		l.failing[what] = why
		if why != "" {
			l.Logf("the firewall events cannot use %s: %s", what, why)
		}
	}
}
