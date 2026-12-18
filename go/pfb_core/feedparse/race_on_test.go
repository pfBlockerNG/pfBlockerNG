//go:build race

package feedparse

// memScale scales the memory limits of the tests: the race detector multiplies what a process holds several times.
const memScale = 4
