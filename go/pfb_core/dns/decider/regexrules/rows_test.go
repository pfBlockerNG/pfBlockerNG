package regexrules

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// The check reads rows as the decider does and as the upgrade numbers them (PHP's \R): a bare CR ends a row too, and CRLF ends
// one row, so a refused row is reported under its own number.
func TestABareCRSeparatesRows(t *testing.T) {
	var out bytes.Buffer
	ok, err := Check(strings.NewReader("^ads\\.example$\r(?=x)y\r\nfine\n"), false, &out)
	if err != nil || ok || !strings.HasPrefix(out.String(), "line 2: '(?=x)y': ") || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("Check = %v, %v, %q; want only line 2 refused", ok, err, out.String())
	}
}

// The check trims a row as the decider does, Python's whitespace included (U+001C to U+001F): a 200-character pattern
// followed by U+001C is within the cap.
func TestTheCheckTrimsAsTheDeciderDoes(t *testing.T) {
	var out bytes.Buffer
	ok, err := Check(strings.NewReader("\x1d"+strings.Repeat("a", 200)+"\x1c# description\n"), true, &out)
	if err != nil || !ok || out.Len() != 0 {
		t.Fatalf("Check = %v, %v, %q; want the 200-character pattern served", ok, err, out.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// A refusal that cannot be written is an error: a partial report must not pass for a complete one.
func TestAReportThatCannotBeWrittenIsAnError(t *testing.T) {
	if _, err := Check(strings.NewReader("(?=x)y\n"), false, failingWriter{}); err == nil {
		t.Fatal("Check with a failing writer = nil error")
	}
}
