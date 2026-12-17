package main

import (
	"bytes"
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// socketGroup is a group the test process may give its files to: a supplementary group when it has one, so that giving the
// socket to it is a change the test can see, else its own group.
func socketGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g != os.Getegid() {
			return g
		}
	}
	return os.Getegid()
}

func TestSocketGroupLetsItsMembersReachTheSocket(t *testing.T) {
	// Given --socket-group, by number or by name (#4797: Andaru's Outpost runs as its own user, in Core's group)
	gid := socketGroup(t)
	g, err := user.LookupGroupId(strconv.Itoa(gid))
	if err != nil {
		t.Fatalf("the test's group %d has no name: %v", gid, err)
	}
	for _, group := range []string{g.Gid, g.Name} {
		t.Run(group, func(t *testing.T) {
			socket := filepath.Join(scratchDir(t), "run", "api.sock")
			ctx, cancel := context.WithCancel(context.Background())
			var stderr syncBuffer
			code := make(chan int, 1)
			go func() {
				code <- run(ctx, []string{"--socket", socket, "--socket-group", group, "--state-dir", filepath.Join(filepath.Dir(filepath.Dir(socket)), "state"),
					"--allow-uid", strconv.Itoa(os.Getuid())}, &stderr)
			}()
			// a run that ends instead of serving is seen at once, not after the watchdog
			waitFor(t, func() bool { return strings.Contains(stderr.String(), "serving API v1 on "+socket) || len(code) > 0 })
			if len(code) > 0 {
				t.Fatalf("run = %d before serving; stderr:\n%s", <-code, stderr.String())
			}
			// Then the socket is 0660 and its folder 0750, both the group's: its members can connect, and the uid check decides
			for _, f := range []struct {
				path string
				mode os.FileMode
			}{{socket, 0o660}, {filepath.Dir(socket), 0o750}} {
				info, err := os.Lstat(f.path)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != f.mode || int(info.Sys().(*syscall.Stat_t).Gid) != gid {
					t.Errorf("%s: mode %v group %d, want mode %v group %d", f.path, info.Mode().Perm(), info.Sys().(*syscall.Stat_t).Gid, f.mode, gid)
				}
			}
			cancel()
			if c := <-code; c != 0 {
				t.Errorf("run = %d after cancel, want 0; stderr:\n%s", c, stderr.String())
			}
		})
	}
}

func TestSocketGroupRefusesAGroupThatCannotBeUsed(t *testing.T) {
	// A cancelled context: a run that wrongly starts stops at once
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name, want string
		args       []string
	}{
		// Given a group the host does not know, Core does not start: a usage error
		{"unknown group", `invalid value "pfb-no-such-group" for flag -socket-group`, []string{"--socket", "api.sock", "--socket-group", "pfb-no-such-group"}},
		// Given no socket (the Outpost's link), there is nothing to give the group
		{"no socket", "--socket-group needs --socket", []string{"--link-fd", "3", "--socket-group", strconv.Itoa(os.Getegid())}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var stderr bytes.Buffer
			args := append([]string{"--state-dir", filepath.Join(scratchDir(t), "state")}, c.args...)
			if code := run(stopped, args, &stderr); code != 2 || !strings.Contains(stderr.String(), c.want) {
				t.Errorf("run %v = %d, stderr %q; want 2 and %q", args, code, stderr.String(), c.want)
			}
		})
	}
}

func TestSocketGroupRefusesAGroupCoreIsNotIn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a file to any group")
	}
	// Given a group Core's user is not a member of (root's), Core cannot give the socket to it and does not start. A
	// cancelled context: a run that wrongly starts stops at once
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range append(groups, os.Getegid()) {
		if g == 0 {
			t.Fatalf("the test's user is in group 0; the test needs a group it is not in")
		}
	}
	socket := filepath.Join(scratchDir(t), "run", "api.sock")
	var stderr bytes.Buffer
	code := run(stopped, []string{"--socket", socket, "--socket-group", "0", "--state-dir", filepath.Join(filepath.Dir(filepath.Dir(socket)), "state")}, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "cannot give") {
		t.Errorf("run = %d, stderr %q; want 1 and the reason", code, stderr.String())
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Errorf("the socket %s is left behind", socket)
	}
}
