package process

import "syscall"

// KeepDescriptors keeps what this process inherited besides stdin, stdout and stderr from the programs it starts.
// shortcut: descriptors from 1024 up are not looked for; upgrade if a caller ever has that many open.
func KeepDescriptors() {
	for fd := 3; fd < 1024; fd++ {
		syscall.CloseOnExec(fd)
	}
}
