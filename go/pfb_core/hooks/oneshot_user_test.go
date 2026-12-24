//go:build linux

package hooks_test

// `pfb-core --run-hooks` runs as root, as the PHP that starts it does, and no .star hook may (#5107). Only root can start it as
// root, so these tests need it: CI's container has it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
// (name: body) in a folder every user may read, with args added.
func rootOneShot(t *testing.T, timeout string, files [][2]string, args ...string) *exec.Cmd {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: only root can start the one-shot as root")
	}
	root := hookstest.Open(t)
	dir, binary := filepath.Join(root, "hooks"), filepath.Join(root, "pfb-core")
	if err := errors.Join(os.Mkdir(dir, 0o755), os.Chmod(dir, 0o755)); err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(pfbCore(t))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, binary, string(program), 0o755)
	var rows []map[string]any
	for _, f := range files {
		writeFile(t, filepath.Join(dir, f[0]), f[1], 0o755)
		rows = append(rows, map[string]any{"script": f[0], "when": "pre", "enabled": "on", "timeout": timeout})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // only salvages a hung run
	t.Cleanup(cancel)
	args = append([]string{"--run-hooks", "pre", "--hook-dir", dir, "--settings-backend-cmd",
		adapter(t, root, projected(rows, func(s string) string { return s }))}, args...)
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = strings.NewReader(`{"lifecycle":"uninstall","pkgOp":"delete"}`)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{0, 4242}}}
	return cmd
}

// ids prints the real and effective user and group ids and every group of the shell that runs it, and of a child of it.
const ids = `who() { echo "$1 $(id -ru) $(id -u) $(id -rg) $(id -g) $(id -G)"; }; who self; sh -c "$(command -v id) -u; $(command -v id) -G"`

// session prints the session id of the shell that runs it, from Linux's /proc.
const session = `read -r line < /proc/$$/stat; set -- ${line##*) }; echo session $4`

// Scenario: the package is removed, as root, with a shell and a Starlark hook. The shell one runs as root, as it always did.
// The Starlark one's process has the ids of --hook-user alone, none of root's groups, no terminal of root's (a session of its
// own), and nothing of root's environment but what http needs. Root's descriptors reach no hook at all.
func TestAStarlarkHookOfRootsOneShotIsTheHookUsers(t *testing.T) {
	var process, descriptors string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		process, descriptors = hookProcess("hook_pre_b.star", "status", "stat", "environ")
	}))
	defer srv.Close()
	cmd := rootOneShot(t, "60", [][2]string{
		{"hook_pre_a.sh", "#!/bin/sh\n" + ids + "\n" + session + "\n( : <&3 ) 2>/dev/null && echo 'root descriptor open'\nexit 0\n"},
		{"hook_pre_b.star", `
def hook(ctx):
    http.get("` + srv.URL + `")
    print("removal=%r" % ctx["pre_uninstall"])
`}}, "--hook-user", "nobody")
	secret, err := os.Create(filepath.Join(t.TempDir(), "roots"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	cmd.ExtraFiles = []*os.File{secret}
	cmd.Env = append(os.Environ(), "HOME=/root", "ROOTS_TOKEN=secret", "HTTPS_PROXY=http://192.0.2.1:3128",
		"HTTP_PROXY=", "no_proxy=192.0.2.2", "ALL_PROXY=http://192.0.2.3", "TZ=UTC", "LANG=C", "LC_ALL=C", "SSL_CERT_FILE=/ca.pem", "SSL_CERT_DIR=/ca")
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Run(); err != nil {
		t.Fatalf("pfb-core: %v\n%s", err, log.String())
	}
	uid, gid := idOf(t, "-u"), idOf(t, "-g")
	for _, want := range []string{"self 0 0 0 0 0 4242\n0\n0 4242\nsession ", "[ pfB Hook ] pre #0 completed\n", "removal=True\n",
		"[ pfB Hook ] pre #1 completed\n"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("want %q in the log:\n%s", want, log.String())
		}
	}
	for _, want := range []string{fmt.Sprintf("\nUid:\t%[1]s\t%[1]s\t%[1]s\t%[1]s\nGid:\t%[2]s\t%[2]s\t%[2]s\t%[2]s\n", uid, gid),
		"\nGroups:\t" + gid + " \n", "\nPFB_WHEN=pre\n", "\nHTTPS_PROXY=http://192.0.2.1:3128\n", "\nHTTP_PROXY=\n", "\nno_proxy=192.0.2.2\n",
		"\nSSL_CERT_FILE=/ca.pem\n", "\nSSL_CERT_DIR=/ca\n"} {
		if !strings.Contains(process, want) {
			t.Errorf("want %q in what the kernel says of the .star hook's process:\n%s", want, process)
		}
	}
	for _, not := range []string{"ROOTS_TOKEN", "\nHOME=", "\nPATH=", "ALL_PROXY", "\nTZ=", "\nLANG=", "\nLC_ALL="} {
		if strings.Contains(process, not) {
			t.Errorf("%q of root's environment reached the .star hook's process:\n%s", not, process)
		}
	}
	if strings.Contains(log.String(), "root descriptor open") || !strings.Contains(descriptors, "socket:") || strings.Contains(descriptors, secret.Name()) {
		t.Errorf("a descriptor root had open reached a hook; the .star one's:\n%s\nlog:\n%s", descriptors, log.String())
	}
	shell := regexp.MustCompile(`(?m)^session (\d+)$`).FindStringSubmatch(log.String())
	star := regexp.MustCompile(`(?m)^\d+ \(.*\) \S \d+ \d+ (\d+) `).FindStringSubmatch(process)
	if shell == nil || star == nil || shell[1] == star[1] {
		t.Errorf("sessions %q of the shell hook and %q of the .star one; want two that differ", shell, star)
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
			cmd := rootOneShot(t, "2", [][2]string{
				{"hook_pre_a.star", "def hook(ctx):\n    print(\"the hook ran\")\n"},
				{"hook_pre_b.sh", "#!/bin/sh\necho next\n"}}, c.args...)
			var log bytes.Buffer
			cmd.Stderr = &log
			if err := cmd.Run(); err != nil {
				t.Errorf("pfb-core: %v", err)
			}
			if strings.Contains(log.String(), "the hook ran") {
				t.Errorf("the hook ran; log:\n%s", log.String())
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

// A .star hook of root's one-shot ends at its timeout, and dies with its one-shot when that is KILLed.
func TestAStarlarkHookOfRootsOneShotEndsAtItsTimeoutOrWithIt(t *testing.T) {
	for _, c := range []struct {
		name, timeout string
		kill          bool
	}{{"timeout", "10", false}, {"the one-shot is killed", "3600", true}} {
		t.Run(c.name, func(t *testing.T) {
			service := newHeldService(t)
			cmd := rootOneShot(t, c.timeout, [][2]string{{"hook_pre_a.star", service.hook()}}, "--hook-user", "nobody")
			var log bytes.Buffer
			cmd.Stderr = &log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			awaitEvent(t, "the hook to start", service.asked)
			if c.kill {
				_ = cmd.Process.Kill()
			}
			if err := cmd.Wait(); (err != nil) != c.kill {
				t.Errorf("pfb-core: %v", err)
			}
			awaitEvent(t, "the hook's process to end", service.gone)
			if timedOut := strings.Contains(log.String(), "[ pfB Hook ] pre #0 TIMED OUT after 10s (killed); continuing\n"); timedOut == c.kill {
				t.Errorf("log:\n%s\ntimed out %v, want %v", log.String(), timedOut, !c.kill)
			}
		})
	}
}
