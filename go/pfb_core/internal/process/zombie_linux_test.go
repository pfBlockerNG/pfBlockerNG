package process

import (
	"testing"

	"golang.org/x/sys/unix"
)

// awaitZombie returns once pid has exited, leaving it unreaped.
func awaitZombie(t *testing.T, pid int) {
	t.Helper()
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatalf("ENVIRONMENT: waitid(%d): %v", pid, err)
		}
		return
	}
}
