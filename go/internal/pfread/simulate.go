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

// Simulate says what pf, with the rules it has loaded now, would do with the packet. It needs root. suppose is whether each of these tables has
// the packet's destination, in place of what the table holds.
func Simulate(ctx context.Context, p fwsim.Packet, suppose map[string]bool) (fwsim.Result, error) {
	if _, err := fwsim.Simulate(&fwsim.Ruleset{}, noEnv{}, p); err != nil {
		return fwsim.Result{}, err // the packet cannot be
	}
	c, err := pfnl.Dial()
	if err != nil {
		return fwsim.Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer c.Close()
	return answer(c, p, func(l *Loaded) (Env, error) {
		running, err := c.Running()
		if err != nil {
			return Env{}, err
		}
		l.Stopped = !running
		if l.Groups, l.Addrs, err = Interfaces(ctx); err != nil {
			return Env{}, err
		}
		var policies []Policy
		policies, l.Under = IPsec(ctx, l.Groups["ipsec"])
		return Env{Loaded: l, Table: supposing(c.InTable, p.Dst.Addr, suppose), Lookup: Lookup, IPsec: policies}, nil
	})
}

// answer evaluates the packet with the rules that src has loaded, in the Env that env makes for them. When pf loaded its rules again
// meanwhile, the tables may be of the new rules, so it starts over: five evaluations at most, each after a Load with its own retries.
func answer(src Source, p fwsim.Packet, env func(*Loaded) (Env, error)) (fwsim.Result, error) {
	for try := 0; ; try++ {
		l, err := Load(src)
		if err != nil {
			return fwsim.Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		e, err := env(l)
		if err != nil {
			return fwsim.Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		res, err := fwsim.Simulate(Convert(l), e.once(), p)
		if err != nil {
			return res, fmt.Errorf("%w: %w", ErrInternal, err)
		}
		switch err := stale(src, l.read, nil); {
		case errors.Is(err, pfnl.ErrReloaded) && try < 4:
		case err != nil:
			return fwsim.Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		default:
			return res, nil
		}
	}
}

// supposing is table with the answers of suppose for the address a.
func supposing(table inTable, a netip.Addr, suppose map[string]bool) inTable {
	return func(name string, of netip.Addr) (netip.Prefix, bool, error) {
		if held, ok := suppose[name]; ok && of == a {
			return netip.PrefixFrom(a, a.BitLen()), held, nil
		}
		return table(name, of)
	}
}

// noEnv answers nothing: for checking the packet alone.
type noEnv struct{}

func (noEnv) Holds(string, netip.Addr, string) fwsim.Holding { return fwsim.Holding{} }
func (noEnv) Route(fwsim.Packet) []fwsim.Route               { return nil }
