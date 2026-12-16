// Package syslogport is pfSense's implementation of Core's platform log port (#4722). The port is slog.Handler: Core hands every line
// it exports to one, as a level, a constant message and the fields. This one decides whether the line is written, and writes it to
// the local syslog: one Handler per log, with the log's own tag, facility and settings.
package syslogport

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"slices"
	"strings"
	"sync"
)

// Handler sends each line to syslog as `level=<level> msg=<message>`, at its level's severity, with every {field} the message names
// replaced by that field's value. A line syslog does not take (not up yet at boot, or restarting) goes to the fallback, and the next
// line dials again.
type Handler struct {
	Socket string // syslogd's datagram socket; "" is the local syslog's own

	tag      string
	facility syslog.Priority
	level    slog.Leveler
	fallback io.Writer
	attrs    []slog.Attr
	*conn
}

// conn is the syslog connection, which the handlers WithAttrs makes share.
type conn struct {
	mu  sync.Mutex
	sys *syslog.Writer
}

// CrowdSec is the CrowdSec bouncer's log: lines from level up.
func CrowdSec(level slog.Leveler, fallback io.Writer) *Handler {
	return &Handler{tag: "pfb_crowdsec", facility: syslog.LOG_DAEMON, level: level, fallback: fallback, conn: &conn{}}
}

// Enabled reports whether a line of this level is written.
func (h *Handler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level.Level() }

// Handle writes one line; its error is the fallback's.
func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	var names []string
	add := func(a slog.Attr) bool {
		names = append(names, "{"+a.Key+"}", a.Value.Resolve().String())
		return true
	}
	r.Attrs(add) // first: the replacer takes the first value of a name
	for _, a := range h.attrs {
		add(a)
	}
	level, send := severity(r.Level)
	line := "level=" + level + " msg=" + escapeControls(strings.NewReplacer(names...).Replace(r.Message))

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sys == nil {
		network := ""
		if h.Socket != "" {
			network = "unixgram"
		}
		h.sys, _ = syslog.Dial(network, h.Socket, h.facility, h.tag)
	}
	// The writer redials by itself after a failed write; an error means this line did not reach syslog
	if h.sys != nil && send(h.sys, line) == nil {
		return nil
	}
	_, err := fmt.Fprintln(h.fallback, line)
	return err
}

// WithAttrs is h with fields every line has.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	with := *h
	with.attrs = slices.Concat(h.attrs, attrs)
	return &with
}

// WithGroup is h: a message names its fields without their group.
func (h *Handler) WithGroup(string) slog.Handler { return h }

// severity is a level's name in the text, and its syslog severity.
func severity(level slog.Level) (string, func(*syslog.Writer, string) error) {
	switch {
	case level < slog.LevelInfo:
		return "debug", (*syslog.Writer).Debug
	case level < slog.LevelWarn:
		return "info", (*syslog.Writer).Info
	case level < slog.LevelError:
		return "warning", (*syslog.Writer).Warning
	}
	return "error", (*syslog.Writer).Err
}

// escapeControls keeps a value from outside from starting a second line.
func escapeControls(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			fmt.Fprintf(&b, `\x%02x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
