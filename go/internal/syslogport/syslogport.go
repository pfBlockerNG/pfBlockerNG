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
	"unicode/utf16"
	"unicode/utf8"
)

// Handler sends each line its log lets through to syslog, in the log's own format and at its level's severity. A line syslog does not
// take (not up yet at boot, or restarting) goes to the fallback, and the next line dials again.
type Handler struct {
	Socket string // syslogd's datagram socket; "" is the local syslog's own

	tag      string
	facility syslog.Priority
	enabled  func(slog.Level) bool
	format   func(level, message string, fields []slog.Attr) string // of one line; the first field of a name counts
	fallback io.Writer
	attrs    []slog.Attr
	*conn
}

// conn is the syslog connection, which the handlers WithAttrs makes share.
type conn struct {
	mu  sync.Mutex
	sys *syslog.Writer
}

// CrowdSec is the CrowdSec bouncer's log: lines from level up, as `level=<level> msg=<message>`, with every {field} the message names
// replaced by that field's value.
func CrowdSec(level slog.Leveler, fallback io.Writer) *Handler {
	return &Handler{tag: "pfb_crowdsec", facility: syslog.LOG_DAEMON, enabled: func(l slog.Level) bool { return l >= level.Level() },
		format: inMessage, fallback: fallback, conn: &conn{}}
}

// SecurityEvents is the log of what pfBlockerNG blocked, permitted and matched (#4724), as `<field>=<value>` pairs, while on says
// so. The rows Core keeps have the same events, so a line that syslog does not take is dropped.
func SecurityEvents(on func() bool) *Handler {
	return &Handler{tag: "pfblockerng", facility: syslog.LOG_LOCAL6, enabled: func(slog.Level) bool { return on() },
		format: pairs, fallback: io.Discard, conn: &conn{}}
}

// Enabled reports whether a line of this level is written.
func (h *Handler) Enabled(_ context.Context, level slog.Level) bool { return h.enabled(level) }

// Handle writes one line; its error is the fallback's.
func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	fields := make([]slog.Attr, 0, r.NumAttrs()+len(h.attrs))
	r.Attrs(func(a slog.Attr) bool { fields = append(fields, a); return true })
	level, send := severity(r.Level)
	line := escapeControls(h.format(level, r.Message, append(fields, h.attrs...)))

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

// inMessage is CrowdSec's format.
func inMessage(level, message string, fields []slog.Attr) string {
	names := make([]string, 0, 2*len(fields))
	for _, f := range fields { // the replacer takes the first value of a name
		names = append(names, "{"+f.Key+"}", f.Value.Resolve().String())
	}
	return "level=" + level + " msg=" + strings.NewReplacer(names...).Replace(message)
}

// listenerInterface is the one field whose value is written as JSON.
const listenerInterface = "listener_interface"

// pairs is the security events' format: a value that holds a space, = or " is quoted.
func pairs(_, _ string, fields []slog.Attr) string {
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(' ')
		}
		v := newlines.Replace(f.Value.Resolve().String())
		switch {
		case f.Key == listenerInterface:
			v = asciiJSON(v)
		case strings.ContainsAny(v, ` ="`):
			v = `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
		}
		b.WriteString(f.Key + "=" + v)
	}
	return b.String()
}

var newlines = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ")

// asciiJSON is s as a JSON string in ASCII: FreeBSD's syslogd rewrites bytes of UTF-8 that look like control characters.
func asciiJSON(s string) string {
	b := []byte{'"'}
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b = append(b, '\\', byte(r))
		case r < utf8.RuneSelf:
			b = append(b, byte(r))
		default:
			for _, u := range utf16.AppendRune(nil, r) {
				b = fmt.Appendf(b, `\u%04x`, u)
			}
		}
	}
	return string(append(b, '"'))
}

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
