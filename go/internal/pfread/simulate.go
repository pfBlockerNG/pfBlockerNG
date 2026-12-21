package pfread

import (
	"context"
	"errors"
	"fmt"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// ErrUnavailable is for what pf or the interfaces could not answer.
var ErrUnavailable = errors.New("pf cannot be read")

// Simulate says what pf, with the rules it has loaded now, would do with the packet. It needs root.
func Simulate(ctx context.Context, p fwsim.Packet) (fwsim.Result, error) {
	c, err := pfnl.Dial()
	if err != nil {
		return fwsim.Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer c.Close()
	l, err := Load(c)
	if err == nil {
		l.Groups, l.Addrs, err = Interfaces(ctx)
	}
	if err != nil {
		return fwsim.Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return fwsim.Simulate(Convert(l), Env{Loaded: l, Table: c.InTable, Lookup: Lookup}, p)
}
