package eventlog

import (
	"context"
	"log/slog"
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
	if !strings.Contains(strings.Join(r.said(), "\n"), "boom") {
		t.Errorf("logged %q, want the panic", r.said())
	}
}

type panicHandler struct {
	slog.Handler
	bad *atomic.Bool
}

func (panicHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h panicHandler) Handle(context.Context, slog.Record) error {
	if h.bad.Swap(false) {
		panic("boom")
	}
	return nil
}

// Scenario (#4986): the row that was made before the panic is written, so the repeat after it has the row that it counts for.
func TestARowMadeBeforeAPanicIsWritten(t *testing.T) {
	var bad atomic.Bool
	bad.Store(true)
	r := start(t, func(_ *rig, c *Config) { c.Security = panicHandler{c.Security, &bad} })
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.rows("ip_block.log", 1)
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	if got := r.rows("ip_block.log", 2); !strings.HasSuffix(got[0], ",+") || !strings.HasSuffix(got[1], ",-") {
		t.Errorf("rows %q, want the event and its repeat", got)
	}
}

// Scenario (#4986): an event that panics as the Log stops does not keep it from stopping.
func TestTheLogStopsAfterAPanic(t *testing.T) {
	r := start(t, func(r *rig, c *Config) {
		r.unnamed = true // the writer waits, so that the stop has the events
		c.Settings = func() Settings { panic("boom") }
	})
	r.Events([]firewall.Event{block("192.0.2.1", 1)})
	r.Stop()
	if !strings.Contains(strings.Join(r.said(), "\n"), "boom") {
		t.Errorf("logged %q, want the panic", r.said())
	}
}
