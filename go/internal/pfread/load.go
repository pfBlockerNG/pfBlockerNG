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
				return nil, stale(src, read, err) // a reload may have taken the anchor away
			}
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
		if ok, e := src.Current(rs); e != nil {
			return errors.Join(err, e)
		} else if !ok {
			return pfnl.ErrReloaded
		}
	}
	return err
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
		if err != nil {
			return false, err
		}
		if len(rs.Rules) > 0 {
			return true, nil
		}
	}
	return false, nil
}
