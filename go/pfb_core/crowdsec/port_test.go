package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// port is an implementation of the platform's log port that keeps what it is handed.
type port struct {
	off     bool
	records []slog.Record
}

func (p *port) Enabled(context.Context, slog.Level) bool { return !p.off }
func (p *port) Handle(_ context.Context, r slog.Record) error {
	p.records = append(p.records, r)
	return nil
}
func (p *port) WithAttrs([]slog.Attr) slog.Handler { return p }
func (p *port) WithGroup(string) slog.Handler      { return p }

// counted is an error that counts how often its text is made.
type counted struct{ times int }

func (c *counted) Error() string { c.times++; return "bad key " + testKey }

// leak has the bouncer log every line whose field may repeat the key, with the key in it.
func leak(t *testing.T, p *port) *counted {
	t.Helper()
	log, err := slog.New(p), &counted{}
	h := newHarness(t)
	h.d.log = log
	h.d.finishUsage(err)
	_, _, _ = newAppSecClient("http://127.0.0.1:1/", testKey, time.Second, "passthrough", log).onFailure(err)
	Refused(err, testKey, p)
	return err
}

// Whatever implements the log port, it is never handed the key: not in a text, nor inside a value it could look into.
func TestNoImplementationOfTheLogPortReceivesTheKey(t *testing.T) {
	p := &port{}
	leak(t, p)
	h := newHarness(t)
	h.d.log = slog.New(p)
	_ = h.d.finishPull(context.Background(), true, nil, &counted{})
	h.d.logUnused(applyResult{invalid: []string{"a", testKey, "c", "d"}})
	var panicked error
	func() { defer h.d.recovered(&panicked); panic(&counted{}) }()
	b, err := start(Config{APIURL: "http://127.0.0.1:1/" + testKey, APIKey: testKey}, p, new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Stop()

	redacted := map[string]bool{}
	for _, r := range p.records {
		r.Attrs(func(a slog.Attr) bool {
			if _, isError := a.Value.Any().(error); isError || strings.Contains(fmt.Sprintf("%+v", a.Value.Any()), testKey) {
				t.Errorf("%q: the field %s = %#v may hand over the key", r.Message, a.Key, a.Value.Any())
			}
			if strings.Contains(a.Value.String(), "[redacted]") {
				redacted[r.Message] = true
			}
			return true
		})
	}
	if len(redacted) != 7 {
		t.Errorf("%d messages had the key replaced: %v; want usage, AppSec, refusal, pull, invalid values, panic and start", len(redacted), redacted)
	}
}

// A line the port does not want costs neither the field's text nor the search for the key in it, and is not handed over.
func TestALineTheLogPortDoesNotWantCostsNothing(t *testing.T) {
	if got := leak(t, &port{}); got.times == 0 {
		t.Fatal("vacuity guard: no text was made for the lines the port wants")
	}
	p := &port{off: true}
	if got := leak(t, p); got.times != 0 || len(p.records) != 0 {
		t.Errorf("%d texts were made and %d lines handed over; want none", got.times, len(p.records))
	}
}

// The port gets the message as a constant that names its fields, and the fields with their own types, never a composed line.
func TestTheLogPortGetsFieldsNotAComposedLine(t *testing.T) {
	p := &port{}
	h := newHarness(t)
	h.d.log = slog.New(p)
	refused := errors.New("pfctl: refused")
	h.d.loaded(inet, "updating", refused)
	if len(p.records) != 1 {
		t.Fatalf("%d records, want 1", len(p.records))
	}
	r := p.records[0]
	got := map[string]any{}
	r.Attrs(func(a slog.Attr) bool { got[a.Key] = a.Value.Any(); return true })
	if r.Level != slog.LevelError || r.Message != "{what} table {table}: {err}" || got["what"] != "updating" || got["table"] != tableV4 || got["err"] != refused {
		t.Errorf("the port got %v %q %v; want the level, the message with its names, and the fields as they are", r.Level, r.Message, got)
	}
}
