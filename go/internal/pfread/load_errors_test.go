package pfread

import (
	"errors"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// failing gives its error for the anchors of a path, or for whether a ruleset is current.
type failing struct {
	*fakePF
	anchors, current error
}

func (f failing) Anchors(string) ([]string, error)    { return nil, f.anchors }
func (f failing) Current(*pfnl.Ruleset) (bool, error) { return true, f.current }

func TestLoadGivesTheErrorsOfAnchorsAndTickets(t *testing.T) {
	boom := errors.New("boom")
	wild := &fakePF{rules: map[string][]pfnl.Rule{"|0": {{AnchorCall: "openvpn/*"}}}}
	if _, err := Load(failing{fakePF: wild, anchors: boom}); !errors.Is(err, boom) {
		t.Errorf("anchors: got %v, want %v", err, boom)
	}
	if _, err := Load(failing{fakePF: &fakePF{}, current: boom}); !errors.Is(err, boom) {
		t.Errorf("ticket: got %v, want %v", err, boom)
	}
}
