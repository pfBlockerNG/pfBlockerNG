// Package contain keeps a panic in one part of Core from ending the process, which pfB-DNS runs in (issue #4986). What f changed before it
// panicked stays, so it goes around a step that holds no lock past its end but with defer.
package contain

import (
	"fmt"
	"runtime/debug"
)

// Panic is a panic, and where it was.
type Panic string

func (p Panic) Error() string { return string(p) }

// Err is f's error, or a Panic.
func Err(f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = Panic(fmt.Sprintf("panic: %v\n%s", p, debug.Stack()))
		}
	}()
	return f()
}

// Do runs f, a step of what. It logs a panic, and reports whether there was none.
func Do(logf func(format string, args ...any), what string, f func()) bool {
	err := Err(func() error { f(); return nil })
	if err != nil {
		logf("%s failed at a step and goes on: %v", what, err)
	}
	return err == nil
}
