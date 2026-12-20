package link

import (
	"context"
	"encoding/json"
	"errors"
	"net"
)

// Platform is Core's request for the platform document (#4448, go/internal/platform): data-free; the Outpost answers with
// PlatformAnswer instead of an Outcome.
const Platform = "platform"

// MaxPlatform caps the answer: the settings adapter's reply cap, which the document's facts come through.
const MaxPlatform = 32 << 20

// PlatformAnswer is the Outpost's answer to a platform request: the document, or Err for a refused request.
type PlatformAnswer struct {
	Err      string          `json:"err,omitempty"`
	Document json.RawMessage `json:"document,omitempty"`
}

// WritePlatform answers a platform request on its control channel: a's JSON, length first.
func WritePlatform(ctrl *net.UnixConn, a PlatformAnswer) error { return writeFrame(ctrl, a) }

// AskPlatform sends the platform request on Core's job link l and returns the document, waiting until ctx ends at the latest. A
// refused request, or an answer over MaxPlatform or cut short, is an error.
func AskPlatform(ctx context.Context, l *net.UnixConn) (json.RawMessage, error) {
	var a PlatformAnswer
	if err := ask(ctx, l, Platform, &a, &a.Err); err != nil {
		return nil, err
	}
	return a.Document, nil
}

// ask sends the data-free request name on l and reads its answer into a; refused, a field of a, is why the Outpost refused it.
func ask(ctx context.Context, l *net.UnixConn, name string, a any, refused *string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctrl, err := startWithin(ctx, l, Job{Name: name}, nil)
	if err != nil {
		return err
	}
	defer ctrl.Close()
	if err := await(ctx, ctrl, func() error { return readFrameCap(ctrl, a, MaxPlatform) }); err != nil {
		return err
	}
	if *refused != "" {
		return errors.New(*refused)
	}
	return nil
}
