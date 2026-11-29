package settings

import (
	"context"
	"slices"
)

// Notifier is a platform's notification driver: how Core tells the user what it works around. Notify gets every fault that
// stands now (none: nothing does), one line of text each; the driver shows the user what is new and withdraws what is gone.
type Notifier interface {
	Notify(ctx context.Context, faults []string) error
}

// Platform is a build's set of drivers, selected together: where the settings live and how the user is told.
type Platform struct {
	Settings Backend
	Notifier Notifier // nil: the faults reach no one
}

// LoadOn is Load over p.Settings, telling p.Notifier of the faults each load works around (a value it leaves out).
func LoadOn(p Platform, schema Schema) (*Store, error) {
	// shortcut: a start assumes nothing stands, so it costs no notification; a notice filed before a restart whose fault went
	// meanwhile stands until the faults next change. Notify at start too if that ever matters.
	s := &Store{backend: p.Settings, schema: schema, notifier: p.Notifier, notified: &[]string{}}
	if err := s.fetch(context.Background()); err != nil { // startup has no method deadline
		return nil, err
	}
	return s, nil
}

// notify hands the notifier the faults of a load when they differ from the last it took; a call it fails is made again by
// the next load.
func (s *Store) notify(ctx context.Context, faults []string) {
	if s.notifier == nil {
		return
	}
	s.mu.Lock()
	same := slices.Equal(*s.notified, faults)
	s.mu.Unlock()
	if same || s.notifier.Notify(ctx, faults) != nil {
		return
	}
	s.mu.Lock()
	s.notified = &faults
	s.mu.Unlock()
}
