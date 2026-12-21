package pfread

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// fakePF answers as pf does: rules by anchor and kind, the anchors in a path, and whether a ruleset is still loaded.
type fakePF struct {
	rules    map[string][]pfnl.Rule // "anchor|kind"
	anchors  map[string][]string
	reloads  int   // the reads that pf loads its rules again during
	fail     error // given for every read of rules
	reads    int
	reloaded bool // of the current read
}

func (f *fakePF) Rules(anchor string, kind uint8) (*pfnl.Ruleset, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	if anchor == "" && kind == pfnl.Filter {
		f.reads++
		f.reloaded = f.reads <= f.reloads
	}
	return &pfnl.Ruleset{Anchor: anchor, Kind: kind, Rules: f.rules[fmt.Sprintf("%s|%d", anchor, kind)]}, nil
}

func (f *fakePF) Current(*pfnl.Ruleset) (bool, error) { return !f.reloaded, nil }

func (f *fakePF) Anchors(path string) ([]string, error) { return f.anchors[path], nil }

func TestLoadReadsEachKindAndWhichAnchorsHoldRules(t *testing.T) {
	call := func(a string) pfnl.Rule { return pfnl.Rule{AnchorCall: a} }
	f := &fakePF{
		rules: map[string][]pfnl.Rule{
			"|0":           {call("openvpn/*"), call("ipsec/*"), call("miniupnpd"), call("relayd"), {Nr: 4}},
			"|4":           {call("natrules/*")},
			"|8":           {{Nr: 7}},
			"|6":           nil,
			"openvpn/a|0":  {{Nr: 0}},
			"natrules/x|0": {{Nr: 0}}, // a filter rule: the nat list does not step into it
			"miniupnpd|0":  {{Nr: 0}},
		},
		anchors: map[string][]string{"openvpn": {"a", "b"}, "natrules": {"x"}},
	}
	l, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[uint8][]pfnl.Rule{0: f.rules["|0"], 4: f.rules["|4"], 6: nil, 8: f.rules["|8"]}; !reflect.DeepEqual(l.Rules, want) {
		t.Errorf("rules: got %v, want %v", l.Rules, want)
	}
	want := map[Anchor]bool{{0, "openvpn/*"}: true, {0, "ipsec/*"}: false, {0, "miniupnpd"}: true, {0, "relayd"}: false, {4, "natrules/*"}: false}
	if !reflect.DeepEqual(l.Busy, want) {
		t.Errorf("busy: got %v, want %v", l.Busy, want)
	}
}

func TestLoadStartsOverWhilePfLoadsItsRulesAgain(t *testing.T) {
	f := &fakePF{rules: map[string][]pfnl.Rule{"|0": {{Nr: 1}}}, reloads: 2}
	if l, err := Load(f); err != nil || len(l.Rules[0]) != 1 || f.reads != 3 {
		t.Errorf("got %v, %v after %d reads, want the rules after 3", l, err, f.reads)
	}
	f = &fakePF{reloads: 100}
	if _, err := Load(f); !errors.Is(err, pfnl.ErrReloaded) || f.reads != 5 {
		t.Errorf("got %v after %d reads, want ErrReloaded after 5", err, f.reads)
	}
}

func TestLoadGivesPfsError(t *testing.T) {
	boom := errors.New("boom")
	if _, err := Load(&fakePF{fail: boom}); !errors.Is(err, boom) {
		t.Errorf("got %v, want %v", err, boom)
	}
	n := 0
	f := &fakePF{fail: pfnl.ErrReloaded}
	_, err := Load(sourceFunc{f, func() {
		n++
		if n > 1 {
			f.fail = nil
		}
	}})
	if err != nil || n != 2 {
		t.Errorf("got %v after %d reads, want a load after a reload refused the first", err, n)
	}
}

// sourceFunc runs before each read of the main filter rules.
type sourceFunc struct {
	*fakePF
	before func()
}

func (s sourceFunc) Rules(anchor string, kind uint8) (*pfnl.Ruleset, error) {
	if anchor == "" && kind == pfnl.Filter {
		s.before()
	}
	return s.fakePF.Rules(anchor, kind)
}
