package main

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"time"
)

// crashBudget of Core's exits within crashWindow start safe mode (#4451): Core is not started again until the operator resets it.
const (
	crashBudget = 5
	crashWindow = 10 * time.Minute
)

// crashes counts Core's exits in the Outpost's crash file, so that daemon(8) restarting the Outpost loses none. The file is the
// pfSense driver's own: its PHP shows safe mode from it, and its reset removes it and restarts the Outpost (pfb_core_safe_mode()).
type crashes struct {
	Exits []int64 `json:"exits"`          // the exits within the window, Unix seconds
	Last  string  `json:"last,omitempty"` // how Core last exited
	Safe  int64   `json:"safe,omitempty"` // when safe mode started, Unix seconds; 0: none
	// Suspended is when Core spent another budget in safe mode, which suspends pfB-ZTA's Enforce (#5744), Unix seconds; 0: it did not
	Suspended int64 `json:"suspended,omitempty"`
}

// exited records an exit at now, as why says Core exited, and reports whether safe mode is on.
func (c *crashes) exited(now time.Time, why string) bool {
	from := now.Add(-crashWindow).Unix()
	c.Exits = append(slices.DeleteFunc(c.Exits, func(t int64) bool { return t < from }), now.Unix())
	c.Last = why
	if len(c.Exits) >= crashBudget {
		c.Safe = now.Unix()
	}
	return c.Safe != 0
}

// delay is how long Core stays down after its last exit: not at all after the only one within the window (#4986).
func (c crashes) delay() time.Duration {
	if len(c.Exits) > 1 {
		return restartDelay
	}
	return 0
}

// loadCrashes reads the crash file path: none ("", or no file) counts no exit, and neither does one that cannot be read.
func loadCrashes(path string) (crashes, error) {
	var c crashes
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		return crashes{}, err
	}
	return c, nil
}

// save replaces the crash file path whole; "" keeps the count in memory only.
func (c crashes) save(path string) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return replaceFile(path, append(b, '\n'))
}
