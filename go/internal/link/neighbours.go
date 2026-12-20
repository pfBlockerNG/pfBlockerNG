package link

import (
	"context"
	"net"
	"net/netip"
	"os"
)

// Neighbours is Core's request for the platform's neighbour table (#1621), which MAC address holds each client address on the
// networks the platform is on: data-free; the Outpost answers with NeighboursAnswer instead of an Outcome.
const Neighbours = "neighbours"

// NeighboursAnswer is the Outpost's answer to a neighbours request: each address without a zone and its MAC address in lower case
// with colons, "" when two devices hold it, or Err.
type NeighboursAnswer struct {
	Err        string                `json:"err,omitempty"`
	Neighbours map[netip.Addr]string `json:"neighbours,omitempty"`
}

// WriteNeighbours answers a neighbours request on its control channel: a's JSON, length first.
func WriteNeighbours(ctrl *net.UnixConn, a NeighboursAnswer) error { return writeFrame(ctrl, a) }

// AnswerNeighbours answers the neighbours request j with the table read gives, and closes files. The request is data-free: one that
// carries anything is refused unread.
func AnswerNeighbours(j Job, ctrl *net.UnixConn, files []*os.File, read func() (map[netip.Addr]string, error)) error {
	for _, f := range files {
		_ = f.Close()
	}
	var a NeighboursAnswer
	if len(j.Args)+len(j.Env)+len(files) > 0 {
		a.Err = "refused: the neighbours request takes no data"
	} else if table, err := read(); err != nil {
		a.Err = "the neighbour table cannot be read: " + err.Error()
	} else {
		a.Neighbours = table
	}
	return WriteNeighbours(ctrl, a)
}

// AskNeighbours sends the neighbours request on Core's job link l and returns the table, waiting until ctx ends at the latest. A
// refused request, or an answer over MaxPlatform or cut short, is an error.
func AskNeighbours(ctx context.Context, l *net.UnixConn) (map[netip.Addr]string, error) {
	var a NeighboursAnswer
	if err := ask(ctx, l, Neighbours, &a, &a.Err); err != nil {
		return nil, err
	}
	return a.Neighbours, nil
}
