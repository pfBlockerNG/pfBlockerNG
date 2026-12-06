package process

import "golang.org/x/sys/unix"

// exitedUnreaped reports whether the child pid has exited, reaped or not, and reaps nothing: kill(pid, 0) succeeds on a zombie.
func exitedUnreaped(pid int) bool {
	var info unix.Siginfo
	switch err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil); err {
	case nil:
		return info.Signo != 0 // si_signo stays 0 while the child runs
	case unix.ECHILD: // reaped, or never the caller's child: no group of the caller's to kill either
		return true
	}
	return false
}
