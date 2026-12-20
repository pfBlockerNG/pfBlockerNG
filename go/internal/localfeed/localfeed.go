// Package localfeed finds the file of a local (file://) feed for the Outposts' localfeed job (#4454, #5092).
package localfeed

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// checkLeaf is os.Lstat; a test seam, to swap the leaf between the check and the open.
var checkLeaf = os.Lstat

// Open opens the file a local feed's URL names, symlinks resolved, when it is a regular file directly in one of the folders dirs;
// the file opened is the file checked. Every refusal reads alike.
func Open(raw string, dirs []string) (*os.File, error) {
	refused := fmt.Errorf("%s is not a regular file directly in a folder a local feed may sit in", raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || u.Host != "" && u.Host != "localhost" {
		return nil, refused
	}
	real, err := filepath.EvalSymlinks(u.Path)
	if err != nil {
		return nil, refused
	}
	checked, err := checkLeaf(real) // before the open, which would wait on a FIFO
	if err != nil || !checked.Mode().IsRegular() || !slices.ContainsFunc(dirs, func(d string) bool {
		rd, err := filepath.EvalSymlinks(d)
		return err == nil && filepath.Dir(real) == rd
	}) {
		return nil, refused
	}
	file, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a FIFO swapped in since the check does not wait
	if err != nil {
		return nil, refused
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(info, checked) { // a leaf swapped since the check
		_ = file.Close()
		return nil, refused
	}
	return file, nil
}
