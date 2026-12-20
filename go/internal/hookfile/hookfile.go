// Package hookfile judges the file of an ADR-12 update hook for whoever runs it: the Outpost's hook job, Core for a
// .star hook (#5107), and the `pfb-core --run-hooks` one-shot. Of any other hook
// Core in an Update sends only the fire point, the name and the PFB_* environment (#4452).
package hookfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Vet returns the absolute path of the hook script of the fire point when (pre or post) in folder, or, with an empty path,
// why it is not run. As pfb_hook_script_valid(), script is a bare hook_<when>_*.sh, .py or .star name that resolves to a
// regular file directly in folder (a symlink to a file there counts; one leading out does not). A .sh or .py hook whose #!
// line names an absolute interpreter that does not exist is not run either; a .star hook's #! line is a comment.
func Vet(folder, when, script string) (path, skipped string) {
	path, ok := regular(folder, when, script)
	if !ok {
		return "", "not a valid file in " + folder
	}
	if name := missingInterpreter(path); name != "" && !strings.HasSuffix(path, ".star") {
		return "", fmt.Sprintf("names interpreter '%s', which does not exist", name)
	}
	return path, ""
}

// regular returns a path with a slash: a name without one would be looked up in PATH.
func regular(folder, when, script string) (string, bool) {
	if strings.Contains(script, "/") || !strings.HasPrefix(script, "hook_"+when+"_") ||
		!strings.HasSuffix(script, ".sh") && !strings.HasSuffix(script, ".py") && !strings.HasSuffix(script, ".star") {
		return "", false
	}
	base, err := filepath.Abs(folder)
	if err != nil {
		return "", false
	}
	dir, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", false
	}
	path := filepath.Join(base, script)
	real, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Dir(real) != dir {
		return "", false
	}
	info, err := os.Stat(real)
	return path, err == nil && info.Mode().IsRegular()
}

// missingInterpreter is the interpreter the #! line of the script at path names when that is an absolute path to
// nothing, else "": exec would report only that the hook does not exist.
func missingInterpreter(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 256)
	n, _ := io.ReadFull(f, head)
	line, ok := strings.CutPrefix(string(head[:n]), "#!")
	if !ok {
		return ""
	}
	line, _, _ = strings.Cut(line, "\n")
	fields := strings.Fields(line)
	if len(fields) == 0 || !filepath.IsAbs(fields[0]) {
		return ""
	}
	if _, err := os.Stat(fields[0]); errors.Is(err, fs.ErrNotExist) {
		return fields[0]
	}
	return ""
}
