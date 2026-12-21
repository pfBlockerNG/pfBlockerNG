package pfnl

import (
	"errors"
	"syscall"
	"testing"
)

// Every question of the reader has an answer: a status alone, without one, is a cut-off answer and not an empty ruleset.
func TestAStatusWithoutAnAnswerIsAnError(t *testing.T) {
	k := &kernel{answer: func(byte, attrs) ([][]byte, syscall.Errno) { return nil, 0 }}
	c := dial(t, k)
	if rs, err := c.Rules("", Filter); !errors.Is(err, errShort) {
		t.Errorf("got %+v, %v, want errShort", rs, err)
	}
}
