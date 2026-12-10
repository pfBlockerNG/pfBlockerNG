// Package logtrim caps a log in place by line count and by age, as the package's log maintenance did in PHP (pfb_log_mgmt,
// ADR-60, issues #264, #1012, #1109, #1257): the newest lines are kept, a leading line older than the age cap or with no
// timestamp is dropped, and the log is rewritten in place, so a shipper that follows its inode sees the same file. A log
// whose lines carry no timestamp takes the line cap alone.
package logtrim

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Mode is where a log line holds its "2006-01-02 15:04:05" timestamp.
type Mode int

const (
	Unstamped Mode = iota // nowhere: the age cap does not apply
	Field0                // the first comma-separated field
	Field1                // the second comma-separated field
)

// Cap is a log's limits. Lines 0 is no line cap, Days 0 no age cap; MarginPct widens both before a trim is due (#1109).
type Cap struct {
	Lines, Days, MarginPct int64
}

const stampLayout = "2006-01-02 15:04:05"

// chunk is how much of a row is read at once.
const chunk = 64 << 10

// Trim applies c to the log at path, read at now. It reports whether the log was rewritten. A missing log is nothing to
// trim; a link, a file with a second hard link or anything but a regular file is an error and is left as it is.
func Trim(path string, c Cap, mode Mode, now time.Time) (bool, error) {
	if mode == Unstamped {
		c.Days = 0
	}
	if c.Lines == 0 && c.Days == 0 {
		return false, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return false, err
	} else if !info.Mode().IsRegular() {
		return false, errors.New(path + ": not a regular file")
	} else if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink > 1 {
		return false, errors.New(path + ": more than one hard link")
	}
	n, err := countLines(f)
	if err != nil {
		return false, err
	}
	if due, err := needed(f, n, c, mode, now); err != nil || !due {
		return false, err
	}
	scratch, err := os.CreateTemp(filepath.Dir(path), ".pfbtrim_")
	if err != nil {
		return false, err
	}
	defer os.Remove(scratch.Name())
	defer scratch.Close()
	if err := candidate(f, n, scratch, c, mode, now); err != nil {
		return false, err
	}
	if _, err := scratch.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	if err := f.Truncate(0); err != nil {
		return false, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	if _, err := io.Copy(f, scratch); err != nil {
		return false, err
	}
	return true, nil
}

// needed is whether a cap is past its margin-widened high-water mark: more than the cap's lines among the log's n, or a first
// line older than the age cap allows or without a timestamp.
func needed(f *os.File, n int64, c Cap, mode Mode, now time.Time) (bool, error) {
	margin := 1 + float64(c.MarginPct)/100
	if c.Lines > 0 && float64(n) > float64(c.Lines)*margin {
		return true, nil
	}
	if c.Days == 0 {
		return false, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	// a row's timestamp is in its first chunk: a long row is never read whole
	first, err := bufio.NewReaderSize(f, chunk).ReadSlice('\n')
	if len(first) == 0 {
		if err == io.EOF {
			return false, nil // an empty log
		}
		return false, err
	}
	ts, ok := lineStamp(bytes.TrimRight(first, "\r\n"), mode)
	// in seconds: the settings allow an age cap past what a time.Duration holds
	return !ok || float64(now.Unix()-ts.Unix()) > float64(c.Days*86400)*margin, nil
}

// candidate writes to out what the log of n lines keeps: its last c.Lines lines (all of them without a line cap), then, with
// an age cap, from the first of those with a timestamp within it on. It streams each row in chunks and dates a row by its
// first, so a row with no line break for many MiB is never held whole.
func candidate(f *os.File, n int64, out io.Writer, c Cap, mode Mode, now time.Time) error {
	skip := int64(0)
	if c.Lines > 0 {
		skip = max(n-c.Lines, 0)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	cutoff := now.Unix() - c.Days*86400
	kept := c.Days == 0
	r := bufio.NewReaderSize(f, chunk)
	w := bufio.NewWriter(out)
	start, keep := true, false // at a row's first chunk; whether the current row is written
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > 0 {
			if start {
				if skip > 0 {
					skip--
					keep = false
				} else {
					if !kept {
						ts, ok := lineStamp(bytes.TrimRight(part, "\r\n"), mode)
						kept = ok && ts.Unix() >= cutoff
					}
					keep = kept
				}
			}
			if keep {
				if _, werr := w.Write(part); werr != nil {
					return werr
				}
			}
			start = part[len(part)-1] == '\n'
		}
		if err == bufio.ErrBufferFull {
			continue
		} else if err == io.EOF {
			return w.Flush()
		} else if err != nil {
			return err
		}
	}
}

// countLines counts as tail(1) does: an unterminated last line is a line.
func countLines(f *os.File) (int64, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	var n int64
	var last byte = '\n'
	buf := make([]byte, 1<<20)
	for {
		k, err := f.Read(buf)
		if k > 0 {
			n += int64(bytes.Count(buf[:k], []byte{'\n'}))
			last = buf[k-1]
		}
		if err == io.EOF {
			break
		} else if err != nil {
			return 0, err
		}
	}
	if last != '\n' {
		n++
	}
	return n, nil
}

// lineStamp is the line's timestamp at mode's position, in the local zone; false for anything but an exact, real one.
func lineStamp(line []byte, mode Mode) (time.Time, bool) {
	var field []byte
	switch mode {
	case Field0:
		field, _, _ = bytes.Cut(line, []byte{','})
	case Field1:
		_, rest, found := bytes.Cut(line, []byte{','})
		if !found {
			return time.Time{}, false
		}
		field, _, _ = bytes.Cut(rest, []byte{','})
	default:
		return time.Time{}, false
	}
	if len(field) != len(stampLayout) {
		return time.Time{}, false
	}
	ts, err := time.ParseInLocation(stampLayout, string(field), time.Local)
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}
