package pfread

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// ErrUnavailable is for what pf or the interfaces could not answer.
var ErrUnavailable = errors.New("pf cannot be read")

// ErrInternal is for a ruleset that the reader made and the simulator refuses.
var ErrInternal = errors.New("the reader made a ruleset that cannot be")

// Simulate says what pf, with the rules it has loaded now, would do with the packet. It needs root.
func Simulate(ctx context.Context, p fwsim.Packet) (fwsim.Result, error) {
	if _, err := fwsim.Simulate(&fwsim.Ruleset{}, noEnv{}, p); err != nil {
		return fwsim.Result{}, err // the packet cannot be
	}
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
	policies, err := IPsec(ctx)
	if err != nil {
		policies = []Policy{{Through: true}} // unread, so any packet may be IPsec's
	}
	res, err := fwsim.Simulate(Convert(l), Env{Loaded: l, Table: c.InTable, Lookup: Lookup, IPsec: policies}, p)
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrInternal, err)
	}
	return res, nil
}

// noEnv answers nothing: for checking the packet alone.
type noEnv struct{}

func (noEnv) Holds(string, netip.Addr, string) fwsim.Holding { return fwsim.Holding{} }
func (noEnv) Route(fwsim.Packet) fwsim.Route                 { return fwsim.Route{} }
