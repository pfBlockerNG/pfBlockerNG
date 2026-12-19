// Go translation of the DNSBL control surface of src/usr/local/pkg/pfblockerng/pfb_unbound.py (PFBL-03):
// pfb_apply_control_command, the one handler both transports route to (the legacy DNS-TXT branch of operate() and Core's
// API, Frontend.Control), and its timers.
//
// Python mutates pfb["python_blacklist"], pfb["gpListDB"] and the gpListDB dict in place. A published snapshot is never
// written (the owner's #3511 rule), so a command here loads the live snapshot, edits copies of what it changes and
// publishes the copy with the same gen: Python clears no decision memo on a control command either, and neither the
// gate nor the Group Policy bypass is memoized. Every publisher (a command, a timer expiry, rebuildAndSwap) holds
// pfbUnbound.publishMu across its load and its store, so two of them never lose each other's write; a query in flight
// keeps the snapshot it loaded (qstate.snap). What the commands set outlives the module in Held (#4584).
package decider

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
	"unicode"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// controlEdit is the copy-on-write view of the live snapshot that one control command writes: nothing is copied until it
// is written. openStats marks a command that newly wants the DNSBL statistics database: it opens once the edit is
// published, outside publishMu, so that a database that is slow to open holds no publisher.
type controlEdit struct {
	live      *snapshot
	settings  *pfbSettings
	gpListDB  map[string]int
	openStats bool
}

func newControlEdit(m *pfbUnbound) *controlEdit { return &controlEdit{live: m.snapshot.Load()} }

func (e *controlEdit) writeSettings() *pfbSettings {
	if e.settings == nil {
		copied := *e.live.settings
		e.settings = &copied
	}
	return e.settings
}

func (e *controlEdit) readSettings() *pfbSettings {
	if e.settings != nil {
		return e.settings
	}
	return e.live.settings
}

func (e *controlEdit) writeGpListDB() map[string]int {
	if e.gpListDB == nil {
		e.gpListDB = maps.Clone(e.live.gpListDB)
		if e.gpListDB == nil {
			e.gpListDB = map[string]int{}
		}
	}
	return e.gpListDB
}

// listed is gpListDB.get(ip) is not None.
func (e *controlEdit) listed(ip string) bool {
	table := e.live.gpListDB
	if e.gpListDB != nil {
		table = e.gpListDB
	}
	_, ok := table[ip]
	return ok
}

// bypass puts ip on the Group Policy bypass list, or takes it off, and has h hold that.
func (e *controlEdit) bypass(h *Held, ip string, on bool) {
	if on {
		e.writeGpListDB()[ip] = 0
	} else {
		delete(e.writeGpListDB(), ip)
	}
	_, configured := e.live.gpConfigured[ip]
	h.setBypass(ip, heldBypass{on: on, configured: configured})
}

// publishControl stores what the edit changed as the next snapshot; the caller holds publishMu.
func (m *pfbUnbound) publishControl(e *controlEdit) {
	if e.settings == nil && e.gpListDB == nil {
		return
	}
	if m.retired.Load() {
		return
	}
	next := *e.live
	next.carryRuntime = false // a control edit is no reload build
	if e.settings != nil {
		next.settings = e.settings
	}
	if e.gpListDB != nil {
		next.gpListDB = e.gpListDB
	}
	m.snapshot.Store(&next)
}

// pyIntMaxStrDigits is sys.get_int_max_str_digits(): CPython 3.11's int() raises a ValueError for a string of more
// digits than this, leading zeros included.
const pyIntMaxStrDigits = 4300

// pyErrReprLimit is the precision of the "%.200R" CPython's int() error text formats the offending string with.
const pyErrReprLimit = 200

// controlDuration is python_control_duration: the seconds of a valid duration (1-3600), else 0 (Python's False). The
// ValueError arms of int() write Python's stderr line.
// shortcut: str.isnumeric() is Unicode's Numeric_Type != None; unicode.IsNumber is Nd, Nl and No, so a CJK numeral
// such as "一" (isnumeric, but int() raises) is "not numeric" here. The result is the same, 0; only Python's stderr
// line for it is not written.
// shortcut: Go's unicode tables are Unicode 17 where Python 3.11's are Unicode 14, so a digit or numeral added since is
// numeric here and not there; only a duration made of such characters, which no writer of the channel emits, differs.
func controlDuration(duration string) int {
	if duration == "" || strings.ContainsFunc(duration, func(r rune) bool { return !unicode.IsNumber(r) }) {
		return 0
	}
	value, digits := 0, 0
	for _, r := range duration {
		digit, ok := decimalDigit(r)
		if !ok {
			// int() takes decimal digits only: "²" is numeric but not an int
			pyStderr("[pfBlockerNG] python_control_duration: invalid literal for int() with base 10: " + pyErrRepr(duration))
			return 0
		}
		digits++
		if value <= 3600 { // past the range the value only has to stay out of it
			value = value*10 + digit
		}
	}
	if digits > pyIntMaxStrDigits {
		pyStderr(fmt.Sprintf("[pfBlockerNG] python_control_duration: Exceeds the limit (%d digits) for integer string conversion: "+
			"value has %d digits; use sys.set_int_max_str_digits() to increase the limit", pyIntMaxStrDigits, digits))
		return 0
	}
	if 0 < value && value <= 3600 {
		return value
	}
	return 0
}

// pyErrRepr is repr(text) cut to the first pyErrReprLimit characters, as "%.200R" formats it.
func pyErrRepr(text string) string {
	repr := []rune(pysem.Repr(text))
	if len(repr) > pyErrReprLimit {
		repr = repr[:pyErrReprLimit]
	}
	return string(repr)
}

// decimalDigit is the value of a Unicode decimal digit (category Nd): the Nd characters come in contiguous runs of ten
// that start at a zero.
func decimalDigit(r rune) (int, bool) {
	if !unicode.Is(unicode.Nd, r) {
		return 0, false
	}
	start := r
	for unicode.Is(unicode.Nd, start-1) {
		start--
	}
	return int((r - start) % 10), true
}

// controlThread is python_control_thread: whether a control timer of that name is running.
func (m *pfbUnbound) controlThread(tname string) bool {
	m.held.mu.Lock()
	defer m.held.mu.Unlock()
	_, active := m.held.ends[tname]
	return active
}

// controlStartThread is python_control_start_thread: the timer tname (sleepTimer, or bypassTimer plus the IP) runs out after
// delay, off the caller's goroutine, and its body then ends what the command set. Python's "thread failed" arms have no Go
// counterpart: starting a timer cannot fail.
func (m *pfbUnbound) controlStartThread(tname string, delay time.Duration) {
	end := time.Now().Add(delay)
	m.held.mu.Lock()
	if m.held.ends == nil {
		m.held.ends = map[string]time.Time{}
	}
	m.held.ends[tname] = end
	m.held.mu.Unlock()
	m.controlAfter(tname, end, delay)
}

// controlAfter runs the body of the timer tname, which ends at end, after delay; the caller holds publishMu.
func (m *pfbUnbound) controlAfter(tname string, end time.Time, delay time.Duration) {
	schedule := m.afterFunc
	if schedule == nil {
		schedule = func(d time.Duration, f func()) {
			if replaced := m.controlTimers[tname]; replaced != nil {
				replaced.Stop()
			}
			if m.controlTimers == nil {
				m.controlTimers = map[string]*time.Timer{}
			}
			m.controlTimers[tname] = time.AfterFunc(d, f)
		}
	}
	schedule(delay, func() {
		if bIP, bypass := strings.CutPrefix(tname, bypassTimer); bypass {
			m.controlAddbypass(bIP, end)
		} else {
			m.controlSleep(end)
		}
	})
}

// controlSleep is python_control_sleep's body once the sleep that ends at end is over: blocking is back on, and the DNSBL
// statistics database init skipped opens (issue #870).
func (m *pfbUnbound) controlSleep(end time.Time) {
	m.publishMu.Lock()
	if m.retired.Load() || !m.held.end(sleepTimer, end) {
		m.publishMu.Unlock()
		return
	}
	edit := newControlEdit(m)
	edit.writeSettings().pythonBlacklist = true
	m.publishControl(edit)
	m.publishMu.Unlock()
	m.openDnsblStatsDbIfWanted(edit.readSettings())
}

// controlAddbypass is python_control_addbypass's body once the sleep that ends at end is over: the IP leaves the Group Policy
// bypass list, unless the settings list it (issue #4584), where Python removed it all the same.
func (m *pfbUnbound) controlAddbypass(bIP string, end time.Time) bool {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	if m.retired.Load() || !m.held.end(bypassTimer+bIP, end) {
		return false
	}
	edit := newControlEdit(m)
	if _, configured := edit.live.gpConfigured[bIP]; configured || !edit.listed(bIP) {
		return false
	}
	delete(edit.writeGpListDB(), bIP)
	m.publishControl(edit)
	return true
}

// pfbApplyControlCommand is pfb_apply_control_command: the single DNSBL-control handler. controlCommand is the
// dot-split token list both transports build; the IP and the duration are validated here, never trusted from the
// transport. It returns (applied, message). It holds publishMu while it edits and publishes, so the check for a running
// timer and the start of one are one step, as the Python callers' GIL-held sequence is not.
func (m *pfbUnbound) pfbApplyControlCommand(controlCommand []string) (bool, string) {
	return m.applyControl(controlCommand, true)
}

// applyControl is pfbApplyControlCommand; with keepRefused false a refused command's edit is dropped, so a refusal changes nothing
// (Core's API, #4459), where Python's handler kept what the command had changed before it refused (the DNS-TXT channel).
func (m *pfbUnbound) applyControl(controlCommand []string, keepRefused bool) (bool, string) {
	m.publishMu.Lock()
	if m.retired.Load() {
		m.publishMu.Unlock()
		return false, ""
	}
	edit := newControlEdit(m)
	controlRcd, controlMsg := m.applyControlCommand(edit, controlCommand)
	if !controlRcd && !keepRefused {
		edit = newControlEdit(m)
	}
	m.publishControl(edit)
	m.publishMu.Unlock()
	if edit.openStats {
		m.openDnsblStatsDbIfWanted(edit.readSettings())
	}
	return controlRcd, controlMsg
}

func (m *pfbUnbound) applyControlCommand(edit *controlEdit, controlCommand []string) (bool, string) {
	controlRcd := false
	controlMsg := ""

	if len(controlCommand) >= 2 {
		switch controlCommand[1] {
		case "disable":
			controlRcd = true
			controlMsg = "Python_control: DNSBL disabled"
			edit.writeSettings().pythonBlacklist = false

			// If duration specified, disable DNSBL Blocking for specified time in seconds
			if len(controlCommand) == 3 && controlCommand[2] != "" {
				// Validate Duration argument
				if duration := controlDuration(controlCommand[2]); duration != 0 {
					// Ensure thread is not active
					if !m.controlThread(sleepTimer) {
						m.controlStartThread(sleepTimer, time.Duration(duration)*time.Second)
						controlMsg = fmt.Sprintf("%s for %d second(s)", controlMsg, duration)
					} else {
						controlRcd = false
						controlMsg = "Python_control: DNSBL disabled: Previous call still in progress"
					}
				} else {
					controlRcd = false
					controlMsg = fmt.Sprintf("Python_control: DNSBL disabled: duration [ %s ] out of range (1-3600sec)", controlCommand[2])
				}
			} else {
				m.held.cancel(sleepTimer) // replaces a timed one (issue #4584), where Python's timer ended this one too
			}
			if controlRcd {
				m.held.disable(true)
			}

		case "enable":
			controlRcd = true
			controlMsg = "Python_control: DNSBL enabled"
			edit.writeSettings().pythonBlacklist = true
			m.held.disable(false)
			// Enabling newly satisfies _dnsbl_stats_wanted: the statistics database init skipped at boot opens once this is
			// published (issue #870).
			edit.openStats = true

		case "addbypass", "removebypass":
			// PFBL-03: reject a malformed bypass command instead of raising
			if len(controlCommand) < 3 || controlCommand[2] == "" {
				return false, "Python_control: Missing bypass IP"
			}
			bIP := strings.ReplaceAll(controlCommand[2], "-", ".")
			address, ok := ipNetwork(bIP)
			if _, err := pysem.IPAddress(bIP); err != nil || !ok {
				return false, fmt.Sprintf("Python_control: Invalid IP: [ %s ]", bIP)
			}
			// The list, its held entry and its timer are keyed by the canonical text the loader writes and a query looks up, not by
			// the spelling typed; the reply still echoes the text typed
			key := address.key

			if !edit.readSettings().gpListDB {
				edit.writeSettings().gpListDB = true
			}

			controlRcd = true
			if controlCommand[1] == "addbypass" {
				controlMsg = fmt.Sprintf("Python_control: Add bypass for IP: [ %s ]", bIP)

				// If duration specified, disable DNSBL Blocking for specified time in seconds
				if len(controlCommand) == 4 && controlCommand[3] != "" {
					// Validate Duration argument
					if duration := controlDuration(controlCommand[3]); duration != 0 {
						// Ensure thread is not active
						if !m.controlThread(bypassTimer + key) {
							edit.bypass(m.held, key, true)
							m.controlStartThread(bypassTimer+key, time.Duration(duration)*time.Second)
							controlMsg = fmt.Sprintf("%s for %d second(s)", controlMsg, duration)
						} else {
							controlRcd = false
							controlMsg = fmt.Sprintf("Python_control: Add bypass for IP: [ %s ]: Previous call still in progress", bIP)
						}
					} else {
						controlRcd = false
						controlMsg = fmt.Sprintf("Python_control: Add bypass for IP: [ %s ]: duration [ %s ] out of range (1-3600sec)", bIP, controlCommand[3])
					}
				} else {
					// Add bypass called without duration
					edit.bypass(m.held, key, true)
				}
			} else {
				if edit.listed(key) {
					controlMsg = fmt.Sprintf("Python_control: Remove bypass for IP: [ %s ]", bIP)
					edit.bypass(m.held, key, false)
				} else {
					controlMsg = fmt.Sprintf("Python_control: IP not in Group Policy: [ %s ]", bIP)
				}
			}
		}
	}

	return controlRcd, controlMsg
}

// ErrControlOff refuses a control command while the settings have DNSBL Control off.
var ErrControlOff = errors.New("DNSBL Control is off in the DNSBL settings")

// Control runs one control command for Core's API (#4459), as pfbApplyControlCommand takes it: "disable" [seconds], "enable",
// "addbypass" IP [seconds] or "removebypass" IP. It returns once the live decider has applied it: (applied, message), where a
// refusal (a timer of that name still running, an invalid argument) changed nothing. A decider without the module has nothing to
// control (errNoModule); DNSBL Control off in the settings refuses every command (ErrControlOff).
func (f *Frontend) Control(command ...string) (bool, string, error) {
	m := f.module
	if m == nil {
		return false, "", ErrNoModule
	}
	if !m.snapshot.Load().settings.pythonControl {
		return false, "", ErrControlOff
	}
	applied, message := m.applyControl(append([]string{"python_control"}, command...), false)
	return applied, message, nil
}
