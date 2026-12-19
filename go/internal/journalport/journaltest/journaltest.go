// Package journaltest is a journal for tests: a socket that takes entries in journald's native protocol, and a decoder of them that
// shares no code with the port.
package journaltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"testing"
	"time"
)

// watchdog only ends a test that is stuck.
const watchdog = time.Minute

// Entry is an entry's fields by name.
type Entry map[string]string

// Journal is the socket.
type Journal struct {
	*net.UnixConn
	t   testing.TB
	buf []byte
}

// Listen makes the socket at path.
func Listen(t testing.TB, path string) *Journal {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &Journal{conn, t, make([]byte, 1<<20)}
}

// Datagram is the next datagram as it came, until the one after it.
func (j *Journal) Datagram() []byte {
	j.t.Helper()
	_ = j.SetReadDeadline(time.Now().Add(watchdog))
	n, err := j.Read(j.buf)
	if err != nil {
		j.t.Fatalf("STUCK/ENVIRONMENT: the journal got no entry: %v", err)
	}
	return j.buf[:n]
}

// Next is the next entry.
func (j *Journal) Next() Entry {
	j.t.Helper()
	e, err := Decode(j.Datagram())
	if err != nil {
		j.t.Fatal(err)
	}
	return e
}

// fieldName is what journald takes from a client: a name that starts with an underscore is its own.
var fieldName = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_]{0,63}$`)

// Decode reads one entry: each field as NAME=value and a line feed, or as NAME, a line feed, the value's length in 8 bytes (little
// endian), the value and a line feed. A field that comes twice, or whose name journald would not take, is an error.
func Decode(b []byte) (Entry, error) {
	e := Entry{}
	for len(b) > 0 {
		line, rest, ok := bytes.Cut(b, []byte{'\n'})
		if !ok {
			return nil, fmt.Errorf("%q does not end in a line feed", b)
		}
		name, value, text := bytes.Cut(line, []byte{'='})
		if !text {
			if len(rest) < 8 {
				return nil, fmt.Errorf("field %q has no length", name)
			}
			n := binary.LittleEndian.Uint64(rest)
			if rest = rest[8:]; uint64(len(rest)) <= n || rest[n] != '\n' {
				return nil, fmt.Errorf("field %q is not as long as it says", name)
			}
			value, rest = rest[:n], rest[n+1:]
		}
		if !fieldName.Match(name) {
			return nil, fmt.Errorf("journald takes no field named %q", name)
		}
		if _, twice := e[string(name)]; twice {
			return nil, fmt.Errorf("field %s comes twice", name)
		}
		e[string(name)] = string(value)
		b = rest
	}
	if len(e) == 0 {
		return nil, errors.New("an entry without a field")
	}
	return e, nil
}
