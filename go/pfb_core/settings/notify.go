package settings

import (
	"context"
	"slices"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
)

// notifyWait bounds one call of the platform's notifier.
const notifyWait = 20 * time.Second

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

// messages is the line of text of each fault.
func messages(faults []*reason.Reason) []string {
	var lines []string
	for _, f := range faults {
		lines = append(lines, f.Message)
	}
	return lines
}

// Report replaces the faults the host finds in settings that load (#1621), as a reference to what the platform does not have. The next
// Notify tells them.
func (s *Store) Report(faults []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reported = faults
}

// Withdraw drops the reported faults that are not among standing. It adds none.
func (s *Store) Withdraw(standing []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reported = slices.DeleteFunc(slices.Clone(s.reported), func(f string) bool { return !slices.Contains(standing, f) })
}

// Notify hands the notifier the faults of the last load and the reported ones when they differ from the last it took; a call it
// fails is made again by the next load or report.
func (s *Store) Notify(ctx context.Context) {
	if s.notifier == nil {
		return
	}
	s.nmu.Lock()
	defer s.nmu.Unlock()
	s.mu.Lock()
	faults := slices.Concat(s.faults, s.reported)
	same := slices.Equal(*s.notified, faults)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, notifyWait) // from its turn on: the notice before it may have taken as long
	defer cancel()
	if same || s.notifier.Notify(ctx, faults) != nil {
		return
	}
	s.mu.Lock()
	s.notified = &faults
	s.mu.Unlock()
}
