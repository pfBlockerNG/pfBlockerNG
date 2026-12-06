package link

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// A stalled list is refused by its deadline and a cut-off one by its early end, each read through the descriptor Core sent:
// never because that descriptor, which Start left in blocking mode, takes no deadline.
func TestAListIsRefusedForItsOwnReason(t *testing.T) {
	old := listWait
	listWait = 100 * time.Millisecond
	t.Cleanup(func() { listWait = old })
	if _, err := ReadList(listOf(t, "192.0.2", false), "10"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("ReadList of a stalled list = %v; want the deadline", err)
	}
	if _, err := ReadList(listOf(t, "192.0", true), "10"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadList of a cut-off list = %v; want its early end", err)
	}
}
