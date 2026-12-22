package pfread

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Source is where Load reads pf's rules: a *pfnl.Conn.
type Source interface {
	Rules(anchor string, kind uint8) (*pfnl.Ruleset, error)
	Current(rs *pfnl.Ruleset) (bool, error)
	Anchors(path string) ([]string, error)
}

// Load reads pf's main ruleset of each kind, and the anchors that it steps into. While pf loads its rules again it
// starts over, four times at most. Groups and Addrs are the caller's to fill.
func Load(src Source) (*Loaded, error) {
	for range 4 {
		if l, err := load(src); !errors.Is(err, pfnl.ErrReloaded) {
			return l, err
		}
	}
	return load(src)
}

func load(src Source) (*Loaded, error) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{}, Anchors: map[Anchor][]*pfnl.Ruleset{}}
	var read []*pfnl.Ruleset
	for _, kind := range []uint8{pfnl.Filter, pfnl.NAT, pfnl.Binat, pfnl.RDR} {
		rs, err := src.Rules("", kind)
		if err != nil {
			return nil, err
		}
		read = append(read, rs)
		l.Rules[kind] = rs.Rules
		for _, r := range rs.Rules {
			a := Anchor{kind, r.AnchorCall}
			if _, seen := l.Anchors[a]; seen || a.Call == "" {
				continue
			}
			sets, err := anchors(src, a)
			if err != nil {
				return nil, stale(src, read, err) // a reload may have taken the anchor away
			}
			read = append(read, sets...)
			l.Anchors[a] = slices.DeleteFunc(sets, func(rs *pfnl.Ruleset) bool { return len(rs.Rules) == 0 })
		}
	}
	if err := stale(src, read, nil); err != nil {
		return nil, err
	}
	l.read = read
	return l, nil
}

// stale is ErrReloaded when pf loaded one of the rulesets again since it was read, else err.
func stale(src Source, read []*pfnl.Ruleset, err error) error {
	for _, rs := range read {
		if ok, e := src.Current(rs); e != nil && !gone(rs.Anchor, e) {
			return errors.Join(err, e)
		} else if !ok {
			return pfnl.ErrReloaded
		}
	}
	return err
}

// anchors reads the rulesets that the call steps into. One that ends in "/*" steps into each anchor directly in that path.
func anchors(src Source, a Anchor) (out []*pfnl.Ruleset, err error) {
	paths := []string{a.Call}
	if parent, ok := strings.CutSuffix(a.Call, "/*"); ok {
		kids, err := src.Anchors(parent)
		if err != nil {
			return nil, err
		}
		paths = paths[:0]
		for _, k := range kids {
			paths = append(paths, parent+"/"+k)
		}
	}
	for _, p := range paths {
		rs, err := src.Rules(p, a.Kind)
		if gone(p, err) {
			return nil, fmt.Errorf("%w: %w", pfnl.ErrReloaded, err)
		} else if err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	return out, nil
}

// gone: pf removes an anchor when its last rule goes, and then does not find it.
func gone(anchor string, err error) bool { return anchor != "" && errors.Is(err, syscall.EINVAL) }
