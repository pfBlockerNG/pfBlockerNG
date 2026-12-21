package pfread

import (
	"errors"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Source is where Load reads pf's rules: a *pfnl.Conn.
type Source interface {
	Rules(anchor string, kind uint8) (*pfnl.Ruleset, error)
	Current(rs *pfnl.Ruleset) (bool, error)
	Anchors(path string) ([]string, error)
}

// Load reads pf's main ruleset of each kind, and whether each anchor it steps into holds rules. While pf loads its rules again it
// starts over, five times at most. Groups and Addrs are the caller's to fill.
func Load(src Source) (*Loaded, error) {
	for range 4 {
		if l, err := load(src); !errors.Is(err, pfnl.ErrReloaded) {
			return l, err
		}
	}
	return load(src)
}

func load(src Source) (*Loaded, error) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{}, Busy: map[Anchor]bool{}}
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
			if _, seen := l.Busy[a]; seen || a.Call == "" {
				continue
			}
			if l.Busy[a], err = busy(src, a); err != nil {
				return nil, err
			}
		}
	}
	for _, rs := range read {
		if ok, err := src.Current(rs); err != nil {
			return nil, err
		} else if !ok {
			return nil, pfnl.ErrReloaded
		}
	}
	return l, nil
}

// busy is whether the anchor holds rules of its kind. A call that ends in "/*" steps into each anchor directly in that path.
func busy(src Source, a Anchor) (bool, error) {
	paths := []string{a.Call}
	if parent, ok := strings.CutSuffix(a.Call, "/*"); ok {
		kids, err := src.Anchors(parent)
		if err != nil {
			return false, err
		}
		paths = paths[:0]
		for _, k := range kids {
			paths = append(paths, parent+"/"+k)
		}
	}
	for _, p := range paths {
		rs, err := src.Rules(p, a.Kind)
		if err != nil || len(rs.Rules) > 0 {
			return err == nil, err
		}
	}
	return false, nil
}
