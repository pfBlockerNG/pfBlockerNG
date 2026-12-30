package eventlog

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// Scenario (#4986): the events that make the writer panic are lost, and the ones after them are written.
func TestTheEventLogGoesOnAfterAPanic(t *testing.T) {
	var bad atomic.Bool
	bad.Store(true)
	r := start(t, func(r *rig, c *Config) {
		c.Settings = func() Settings {
			if bad.Swap(false) {
				panic("boom")
			}
			return *r.settings.Load()
		}
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.eventually("the panic is not logged", func() bool { return strings.Contains(strings.Join(r.said(), "\n"), "boom") })
	r.Events([]firewall.Event{block("192.0.2.2", 1)})
	if got := column(r.rows("ip_block.log", 1), 8); !slices.Equal(got, []string{"192.0.2.2"}) {
		t.Errorf("sources %q, want the event after the panic", got)
	}
}

// Scenario (#4986): a name lookup that panics gives no name, and its event is written.
func TestAnEventWhoseNameLookupPanicsIsWritten(t *testing.T) {
	r := start(t, func(r *rig, c *Config) {
		r.settings.Store(&Settings{RDNS: true})
		c.LookupAddr = func(context.Context, string) ([]string, error) { panic("boom") }
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	if got := column(r.rows("ip_block.log", 1), 17); !slices.Equal(got, []string{unknown}) {
		t.Errorf("names %q, want none", got)
	}
}
