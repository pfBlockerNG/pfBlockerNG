//go:build !linux && !freebsd

package main

import "syscall"

// dieWithParent does nothing here: Core still stops on the link's EOF.
func dieWithParent(*syscall.SysProcAttr) {}
