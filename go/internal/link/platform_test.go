package link

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// A platform answer longer than 32 MiB (MaxPlatform) is refused before its body is read, and one cut short is an error (#4448).
func TestAPlatformAnswerOverTheCapOrCutShortIsRefused(t *testing.T) {
	var a PlatformAnswer
	over := binary.BigEndian.AppendUint32(nil, 32<<20+1)
	if err := readFrameCap(bytes.NewReader(over), &a, MaxPlatform); err == nil || err.Error() != "the answer is too large" {
		t.Errorf("an answer of 32 MiB + 1 bytes = %v; want it refused as too large", err)
	}
	short := append(binary.BigEndian.AppendUint32(nil, 10), `{"err`...)
	if err := readFrameCap(bytes.NewReader(short), &a, MaxPlatform); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("an answer cut short = %v; want io.ErrUnexpectedEOF", err)
	}
}
