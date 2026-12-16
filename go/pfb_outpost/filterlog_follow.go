package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

// maxLogLine is the longest line the follower gives out: filterlog's own are a few hundred bytes. A longer one is skipped whole.
const maxLogLine = 4096

// follower gives out the lines of a log that syslogd writes and newsyslog rotates, from the end the file had at its first poll.
type follower struct {
	path  string
	polls bool       // polled before: a file that appears from then on is read from its start
	files []*logFile // the one at path last, before it the one it replaced, which syslogd may still write to
}

// logFile is one open file of the log.
type logFile struct {
	f       *os.File
	info    fs.FileInfo
	off     int64
	rest    []byte // the start of a line whose end is not written yet
	skip    bool   // rest was over maxLogLine: drop what follows up to the line's end
	written bool   // syslogd wrote here: the file has a filterlog line, not newsyslog's own first line alone
}

// poll gives every line that was completed since the last poll to line. After a rotation syslogd goes on in the old file until
// newsyslog's HUP reaches it, so the old one is read on until syslogd has written to the new one, and once more after that.
func (t *follower) poll(line func(string)) error {
	first := !t.polls
	t.polls = true
	moved := len(t.files) == 2 && t.files[1].written
	for _, l := range t.files {
		if err := l.read(line); err != nil {
			return err
		}
	}
	if moved {
		t.drop()
	}
	now, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // not written yet, or newsyslog is about to make it
	}
	if err != nil {
		return err
	}
	if n := len(t.files); n > 0 && os.SameFile(now, t.files[n-1].info) {
		return nil
	}
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	l := &logFile{f: f}
	if l.info, err = f.Stat(); err != nil {
		_ = f.Close()
		return err
	}
	if first {
		l.off = l.info.Size()
	}
	t.files = append(t.files, l)
	if len(t.files) > 2 { // rotated twice: syslogd had its HUP for the first
		t.drop()
	}
	return l.read(line)
}

// drop closes the oldest file.
func (t *follower) drop() {
	_ = t.files[0].f.Close()
	t.files = t.files[1:]
}

// read gives the lines completed since the last read. A file shorter than what was read was emptied: it is read from its start.
func (l *logFile) read(line func(string)) error {
	now, err := l.f.Stat()
	if err != nil {
		return err
	}
	if now.Size() < l.off {
		l.off, l.rest, l.skip = 0, nil, false
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := l.f.ReadAt(buf, l.off)
		l.off += int64(n)
		l.split(buf[:n], line)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// split gives the lines that b completes and keeps the start of the one it does not.
func (l *logFile) split(b []byte, line func(string)) {
	for {
		end := bytes.IndexByte(b, '\n')
		if end < 0 {
			break
		}
		if !l.skip && len(l.rest)+end <= maxLogLine {
			text := string(l.rest) + string(b[:end])
			l.written = l.written || strings.Contains(text, "filterlog")
			line(text)
		}
		l.rest, l.skip = nil, false
		b = b[end+1:]
	}
	if l.skip = l.skip || len(l.rest)+len(b) > maxLogLine; l.skip {
		l.rest = nil
		return
	}
	l.rest = append(l.rest, b...)
}

func (t *follower) close() {
	for _, l := range t.files {
		_ = l.f.Close()
	}
	t.files = nil
}
