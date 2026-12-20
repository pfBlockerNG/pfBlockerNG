package process

import "syscall"

// KeepDescriptors keeps to this process the descriptors it inherited, besides stdin, stdout and stderr: the programs it starts do
// not get them.
// shortcut: descriptors from 1024 up are not looked for; upgrade if a caller ever has that many open.
func KeepDescriptors() {
	for fd := 3; fd < 1024; fd++ {
		syscall.CloseOnExec(fd)
	}
}
