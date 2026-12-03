//go:build linux || freebsd

package main

import "syscall"

// dieWithParent has the kernel send Core TERM when the Outpost dies, so a KILLed Outpost leaves no Core behind.
func dieWithParent(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGTERM }
