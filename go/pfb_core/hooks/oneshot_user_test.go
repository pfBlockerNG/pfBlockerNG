//go:build linux || freebsd

package hooks_test

// `pfb-core --run-hooks` runs as root, as the PHP that starts it does, and no .star hook may (#5107). Only root can start it as
// root, so these tests need it: CI's container has it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
)

// rootOneShot is the --run-hooks command of root, with a supplementary group more, for pre hooks of the files given
// (name: body) in a folder every user may read, with args added. "{dir}" in a body is a folder every user may write.
func rootOneShot(t *testing.T, timeout string, files [][2]string, args ...string) (cmd *exec.Cmd, dir string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: only root can start the one-shot as root")
	}
	root := hookstest.Open(t)
	dir, binary := filepath.Join(root, "out"), filepath.Join(root, "pfb-core")
	for path, mode := range map[string]os.FileMode{dir: 0o777, filepath.Join(root, "hooks"): 0o755} {
		if err := errors.Join(os.Mkdir(path, mode), os.Chmod(path, mode)); err != nil {
			t.Fatal(err)
		}
	}
	program, err := os.ReadFile(pfbCore(t))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, binary, string(program), 0o755)
	var rows []map[string]any
	for _, f := range files {
		writeFile(t, filepath.Join(root, "hooks", f[0]), strings.ReplaceAll(f[1], "{dir}", dir), 0o755)
		rows = append(rows, map[string]any{"script": f[0], "when": "pre", "enabled": "on", "timeout": timeout})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // only salvages a hung run
	t.Cleanup(cancel)
	args = append([]string{"--run-hooks", "pre", "--hook-dir", filepath.Join(root, "hooks"), "--settings-backend-cmd",
		adapter(t, root, projected(rows, func(s string) string { return s }))}, args...)
	cmd = exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = strings.NewReader(`{"lifecycle":"uninstall","pkgOp":"delete"}`)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{0, 4242}}}
	return cmd, dir
}

// ids prints the real and effective user and group ids and every group of the shell that runs it, and of a child of it.
const ids = `who() { echo "$1 $(id -ru) $(id -u) $(id -rg) $(id -g) $(id -G)"; }; who self; sh -c "$(command -v id) -u; $(command -v id) -G"`

// session prints the session id of the shell that runs it, from Linux's /proc.
const session = `read -r line < /proc/$$/stat; set -- ${line##*) }; echo session $4`

// Scenario: the package is removed, as root, with a shell and a Starlark hook. The shell one runs as root, as it always did.
// The Starlark one, the program it runs and that program's child have the ids of --hook-user alone, none of root's groups,
// none of the descriptors root had open, no terminal of root's (a session of its own), and nothing of root's environment but
// what a program needs to run. Root's descriptors reach no hook at all: a .star hook's process could hand them on.
func TestAStarlarkHookOfRootsOneShotAndWhatItRunsAreTheHookUsers(t *testing.T) {
	cmd, dir := rootOneShot(t, "60", [][2]string{
		{"hook_pre_a.sh", "#!/bin/sh\n" + ids + "\n" + session + "\n( : <&3 ) 2>/dev/null && echo 'root descriptor open'\nexit 0\n"},
		{"hook_pre_b.star", `
def hook(ctx):
    print(run(["/bin/sh", "-c", ` + "'''" + ids + "'''" + `])["output"])
    print(run(["/bin/sh", "-c", ` + "'''" + session + "'''" + `])["output"])
    print("env:\n" + run(["/usr/bin/env"])["output"])
    print("removal=%r" % ctx["pre_uninstall"])
    print("fd=%r" % run(["/bin/sh", "-c", "( : <&3 ) 2>/dev/null && echo open"])["output"])
    print("write=%d" % run(["/bin/sh", "-c", "echo x > {dir}/../hooks/hook_pre_a.sh"])["status"])
    run(["/bin/sh", "-c", "echo x > {dir}/made"])
`}}, "--hook-user", "nobody")
	secret, err := os.Create(filepath.Join(t.TempDir(), "roots"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	cmd.ExtraFiles = []*os.File{secret}
	cmd.Env = append(os.Environ(), "HOME=/root", "ROOTS_TOKEN=secret", "HTTPS_PROXY=http://192.0.2.1:3128",
		"all_proxy=http://192.0.2.1:3129", "SSL_CERT_FILE=/ca.pem", "SSL_CERT_DIR=/ca")
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Run(); err != nil {
		t.Fatalf("pfb-core: %v\n%s", err, log.String())
	}
	uid, gid := idOf(t, "-u"), idOf(t, "-g")
	for _, want := range []string{"self 0 0 0 0 0 4242\n0\n0 4242\nsession ", "[ pfB Hook ] pre #0 completed\n",
		fmt.Sprintf("self %[1]s %[1]s %[2]s %[2]s %[2]s\n%[1]s\n%[2]s\n", uid, gid), "removal=True\n", "\nPFB_WHEN=pre\n", "\nHTTPS_PROXY=http://192.0.2.1:3128\n",
		"\nall_proxy=http://192.0.2.1:3129\n", "\nSSL_CERT_FILE=/ca.pem\n", "\nSSL_CERT_DIR=/ca\n", `fd=""` + "\n", "write=2\n",
		"[ pfB Hook ] pre #1 completed\n"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("want %q in the log:\n%s", want, log.String())
		}
	}
	_, env, _ := strings.Cut(log.String(), "env:\n")
	for _, not := range []string{"ROOTS_TOKEN", "\nHOME="} {
		if strings.Contains("\n"+env, not) {
			t.Errorf("%q of root's environment reached the .star hook's program:\n%s", not, env)
		}
	}
	if strings.Contains(log.String(), "root descriptor open") {
		t.Errorf("a descriptor root had open reached a hook:\n%s", log.String())
	}
	if sids := regexp.MustCompile(`(?m)^session (\d+)$`).FindAllStringSubmatch(log.String(), -1); len(sids) != 2 || sids[0][1] == sids[1][1] {
		t.Errorf("sessions %q of the shell and the .star hook's programs; want two that differ:\n%s", sids, log.String())
	}
	if info, err := os.Stat(filepath.Join(dir, "made")); err != nil || fmt.Sprint(info.Sys().(*syscall.Stat_t).Uid) != uid {
		t.Errorf("the program's file: %v, %v; want it user %s's", info, err, uid)
	}
}

func idOf(t *testing.T, flag string) string {
	t.Helper()
	out, err := exec.Command("id", flag, "nobody").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// WHEN root's one-shot is given no user to drop to, or one it cannot drop to, THEN no .star hook runs, the log says why, and
// the next hook runs.
func TestAStarlarkHookOfRootsOneShotDoesNotRunWithoutAUser(t *testing.T) {
	for _, c := range []struct {
		name, why string
		args      []string
	}{
		{"none", "cannot run as root, and --hook-user names no other user", nil},
		{"no account", "cannot run as root, and not as --hook-user: user: unknown user pfb-no-such-user", []string{"--hook-user", "pfb-no-such-user"}},
		{"root itself", "cannot run as root, and not as --hook-user: the account root (uid 0, gid 0) is not an unprivileged one", []string{"--hook-user", "root"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd, dir := rootOneShot(t, "2", [][2]string{
				{"hook_pre_a.star", "def hook(ctx):\n    run([\"/usr/bin/env\", \"touch\", \"{dir}/ran\"])\n"},
				{"hook_pre_b.sh", "#!/bin/sh\necho next\n"}}, c.args...)
			var log bytes.Buffer
			cmd.Stderr = &log
			if err := cmd.Run(); err != nil {
				t.Errorf("pfb-core: %v", err)
			}
			if exists(filepath.Join(dir, "ran")) {
				t.Error("the hook ran")
			}
			if want := "[ pfB Hook ] pre #0 script 'hook_pre_a.star' " + c.why + "; skipping\n"; !strings.Contains(log.String(), want) {
				t.Errorf("want %q in the log:\n%s", want, log.String())
			}
			if !strings.Contains(log.String(), "next\n[ pfB Hook ] pre #1 completed\n") {
				t.Errorf("the next hook did not run; log:\n%s", log.String())
			}
		})
	}
}

// A .star hook of root's one-shot that reaches its timeout, or whose one-shot is KILLed, dies with the program it runs, which
// holds a FIFO open for writing.
func TestAStarlarkHookOfRootsOneShotEndsAtItsTimeoutOrWithItWithWhatItRuns(t *testing.T) {
	for _, c := range []struct {
		name, timeout string
		kill          bool
	}{{"timeout", "10", false}, {"the one-shot is killed", "3600", true}} {
		t.Run(c.name, func(t *testing.T) {
			cmd, dir := rootOneShot(t, c.timeout, [][2]string{{"hook_pre_a.star", `
def hook(ctx):
    run(["/bin/sh", "-c", "exec 3> {dir}/held; echo go >&3; exec sleep 120"], timeout = 120)
`}}, "--hook-user", "nobody")
			held := filepath.Join(dir, "held")
			if err := errors.Join(syscall.Mkfifo(held, 0o666), os.Chmod(held, 0o666)); err != nil {
				t.Fatal(err)
			}
			fifo, err := os.OpenFile(held, os.O_RDWR|syscall.O_NONBLOCK, 0) // a writing end more, so that no EOF comes before the program opens its own
			if err != nil {
				t.Fatal(err)
			}
			defer fifo.Close()
			reader, err := os.OpenFile(held, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			var log bytes.Buffer
			cmd.Stderr = &log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			awaitLine(t, "the program to open the FIFO", reader)
			_ = fifo.Close()
			if c.kill {
				_ = cmd.Process.Kill()
			}
			if err := cmd.Wait(); (err != nil) != c.kill {
				t.Errorf("pfb-core: %v", err)
			}
			_ = reader.SetReadDeadline(time.Now().Add(hang))
			if _, err := io.ReadAll(reader); err != nil {
				t.Errorf("the program outlives its hook: %v", err)
			}
			if timedOut := strings.Contains(log.String(), "[ pfB Hook ] pre #0 TIMED OUT after 10s (killed); continuing\n"); timedOut == c.kill {
				t.Errorf("log:\n%s\ntimed out %v, want %v", log.String(), timedOut, !c.kill)
			}
		})
	}
}
