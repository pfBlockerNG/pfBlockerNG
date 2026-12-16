package main

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

// follower gives out the lines of a log that syslogd writes and newsyslog rotates, from the end the file had at its first poll.
type follower struct {
	path  string
	polls bool       // looked at path before: a file that appears from then on is read from its start
	files []*logFile // the one at path last, before it the one it replaced, which syslogd may still write to
}

// logFile is one open file of the log.
type logFile struct {
	f       *os.File
	info    fs.FileInfo
	r       *bufio.Reader
	off     int64  // what was read of it
	rest    string // the start of a line whose end is not written yet
	written bool   // syslogd wrote here: the file has a filterlog line, not newsyslog's own first line alone
}

// poll gives every line that was completed since the last poll to line. After a rotation syslogd goes on in the old file until
// newsyslog's HUP reaches it, so the old one is read on until syslogd has written to the new one, and once more after that.
func (t *follower) poll(line func(string)) error {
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
		t.polls = true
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
	l := &logFile{f: f, r: bufio.NewReader(f)}
	if l.info, err = f.Stat(); err == nil && !t.polls {
		l.off, err = f.Seek(0, io.SeekEnd)
	}
	if err != nil {
		_ = f.Close()
		return err
	}
	t.polls = true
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
		if _, err := l.f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		l.off, l.rest = 0, ""
	}
	for {
		text, err := l.r.ReadString('\n')
		l.off += int64(len(text))
		l.rest += text
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		l.written = l.written || strings.Contains(l.rest, "filterlog")
		line(strings.TrimSuffix(l.rest, "\n"))
		l.rest = ""
	}
}

func (t *follower) close() {
	for _, l := range t.files {
		_ = l.f.Close()
	}
	t.files = nil
}
