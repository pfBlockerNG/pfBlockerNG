//go:build !linux && !freebsd

package main

import "syscall"

// dieWithParent does nothing here: Core stops on the link's EOF once it serves.
func dieWithParent(*syscall.SysProcAttr) {}
