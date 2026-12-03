//go:build linux || freebsd

package main

import "syscall"

// dieWithParent has the kernel TERM Core when the Outpost dies, also while Core is still starting and reads no link. Linux
// sends it when the forking thread exits, so the supervisor forks from the one OS thread it keeps for its whole life.
func dieWithParent(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGTERM }
