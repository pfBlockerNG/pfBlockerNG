// Package journalport is the implementation of Core's platform log port for a platform with systemd (#4980): it writes each line as an
// entry of a journal, in journald's native protocol (https://systemd.io/JOURNAL_NATIVE_PROTOCOL/). The port is slog.Handler, as of
// syslogport; here the message is the entry's own text, and each field is named as the entry names it, but for the prefix PFB_.
package journalport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxQueued   = 10000       // the entries that wait for the journal: past it the newest are lost
	maxValue    = 4000        // bytes of a value, so that journalctl -o json still shows it, and an entry fits in a datagram
	sendWait    = time.Second // how long an entry waits for a full journal before its socket is looked up again
	stopWait    = time.Second // how long Stop waits for the journal in all
	reportEvery = time.Minute // the losses are logged at most this often
)

// Handler queues each line as an entry for the journal. It never waits: one goroutine sends the entries, until Stop.
type Handler struct {
	attrs []slog.Attr
	*port
}

// port is one journal's socket, which the handlers WithAttrs makes share.
type port struct {
	socket string
	logf   func(string, ...any)
	queue  chan []byte
	lost   atomic.Int64           // the entries lost since the last report
	why    atomic.Pointer[string] // why the last of them was

	stopping chan struct{}
	stopBy   time.Time // set before stopping is closed
	done     chan struct{}
	conn     *net.UnixConn // the sender's own; nil: none
}

// Open starts the handler of the journal whose native socket is at path. The socket need not be there yet. logf gets the count of the
// entries the journal does not take.
func Open(path string, logf func(string, ...any)) *Handler {
	p := &port{socket: path, logf: logf, queue: make(chan []byte, maxQueued), stopping: make(chan struct{}), done: make(chan struct{})}
	go p.run()
	return &Handler{port: p}
}

// Stop sends what is queued, for at most about a second, counts the rest as lost, and ends the handler. Nothing may log to it any more.
func (h *Handler) Stop() {
	h.stopBy = time.Now().Add(stopWait)
	close(h.stopping)
	<-h.done
	h.report()
}

// Enabled is true: what is logged at all is decided before.
func (h *Handler) Enabled(context.Context, slog.Level) bool { return true }

// Handle queues one entry. Its time is the event's own, in PFB_TIME.
func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	field := func(name, value string) { b.WriteString(name + "=" + text(value) + "\n") }
	field("MESSAGE", r.Message)
	field("PRIORITY", priority(r.Level))
	field("SYSLOG_IDENTIFIER", "pfblockerng")
	field("PFB_TIME", r.Time.UTC().Format(time.RFC3339Nano))
	add := func(a slog.Attr) bool { field("PFB_"+a.Key, a.Value.Resolve().String()); return true }
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)
	select {
	case h.queue <- []byte(b.String()):
	default:
		h.lose("it is too slow")
	}
	return nil
}

// WithAttrs is h with fields every entry has.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &Handler{slices.Concat(h.attrs, attrs), h.port}
}

// WithGroup is h: an entry's fields have no groups.
func (h *Handler) WithGroup(string) slog.Handler { return h }

// priority is a level's syslog severity.
func priority(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return "7"
	case level < slog.LevelWarn:
		return "6"
	case level < slog.LevelError:
		return "4"
	}
	return "3"
}

// text is s as one line of UTF-8, so that no value ends its field: its control characters are escaped, its invalid bytes replaced. Past
// maxValue it is cut, and ends in an ellipsis.
func text(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxValue {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			fmt.Fprintf(&b, `\x%02x`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// run is the sender.
func (p *port) run() {
	defer close(p.done)
	for {
		select {
		case entry := <-p.queue:
			p.send(entry)
		case <-p.stopping:
			for {
				select {
				case entry := <-p.queue:
					p.send(entry)
				default:
					if p.conn != nil {
						_ = p.conn.Close()
					}
					return
				}
			}
		}
	}
}

// send gives the journal one entry, or counts it as lost. A journal that is full is waited for; one that has gone is looked for once.
func (p *port) send(entry []byte) {
	for {
		connected := p.conn != nil
		var err error
		if !connected {
			p.conn, err = net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p.socket, Net: "unixgram"})
		}
		stopping := false
		if err == nil {
			deadline := time.Now().Add(sendWait)
			select {
			case <-p.stopping:
				deadline, stopping = p.stopBy, true
			default:
			}
			_ = p.conn.SetWriteDeadline(deadline)
			if _, err = p.conn.Write(entry); err == nil {
				return
			}
			_ = p.conn.Close()
		}
		p.conn = nil
		if full := errors.Is(err, os.ErrDeadlineExceeded); full && stopping || !full && !connected {
			p.lose(err.Error())
			return
		}
	}
}

// lose counts a lost entry. The first one since a report has the next one made.
func (p *port) lose(why string) {
	p.why.Store(&why)
	if p.lost.Add(1) == 1 {
		time.AfterFunc(reportEvery, p.report)
	}
}

// report logs how many entries were lost since the last report.
func (p *port) report() {
	if n := p.lost.Swap(0); n > 0 {
		p.logf("%d entries were lost: the journal at %s did not take them: %s", n, p.socket, *p.why.Load())
	}
}
