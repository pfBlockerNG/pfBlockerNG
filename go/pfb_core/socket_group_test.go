package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// ownGroups is every gid the test process holds: its effective one and its supplementary ones.
func ownGroups(t *testing.T) []int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	return append(groups, os.Getegid())
}

// unusedGID is a gid the test process does not hold and the host has no group record for: root may still give files to it.
func unusedGID(t *testing.T) int {
	t.Helper()
	own := ownGroups(t)
	for gid := 2000000000; gid < 2000001000; gid++ {
		var unknown user.UnknownGroupIdError
		if _, err := user.LookupGroupId(strconv.Itoa(gid)); errors.As(err, &unknown) && !slices.Contains(own, gid) {
			return gid
		}
	}
	t.Fatal("no unused gid in 2000000000-2000000999")
	return -1
}

// socketGroup is a gid that giving the socket to is a change the test can see: as root an unused number (no group record),
// otherwise a supplementary group of the test's user. It skips when a user that is not root has none.
func socketGroup(t *testing.T) int {
	t.Helper()
	if os.Geteuid() == 0 {
		return unusedGID(t)
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g != os.Getegid() {
			return g
		}
	}
	t.Skip("the test's user has no supplementary group to give the socket to")
	return -1
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// startGroupedCore runs Core with args until the test ends, cancelling and joining it then, also when an assertion fails. It
// returns once Core serves on socket, or fails the test with Core's output when Core ends first.
func startGroupedCore(t *testing.T, socket string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var stderr syncBuffer
	code := make(chan int, 1)
	go func() { code <- run(ctx, args, &stderr) }()
	ended := false
	t.Cleanup(func() {
		cancel()
		if c := <-code; c != 0 && !ended {
			t.Errorf("run = %d after cancel, want 0; stderr:\n%s", c, stderr.String())
		}
	})
	// a run that ends instead of serving is seen at once, not after the watchdog
	waitFor(t, func() bool { return strings.Contains(stderr.String(), "serving API v1 on "+socket) || len(code) > 0 })
	if len(code) > 0 {
		ended = true
		c := <-code
		code <- c // for the cleanup's join
		t.Fatalf("run = %d before serving; stderr:\n%s", c, stderr.String())
	}
}

// wantModeAndGroup fails the test unless path has mode and belongs to gid.
func wantModeAndGroup(t *testing.T, path string, mode os.FileMode, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if have := int(info.Sys().(*syscall.Stat_t).Gid); info.Mode().Perm() != mode || have != gid {
		t.Errorf("%s: mode %v group %d, want mode %v group %d", path, info.Mode().Perm(), have, mode, gid)
	}
}

func TestSocketGroupLetsItsMembersReachTheSocket(t *testing.T) {
	// Given --socket-group, by number or by name (#4797: Andaru's Outpost runs as its own user, in Core's group). The gid
	// is one the test does not create files with, so the socket and its folder are its only when Core gives them to it.
	gid := socketGroup(t)
	groups := []struct{ kind, group string }{{"number", strconv.Itoa(gid)}}
	if os.Geteuid() == 0 {
		// root: the number has no group record, which a number never needs; the name is any named group root is not in
		for _, name := range []string{"daemon", "bin", "sys", "adm", "nogroup", "nobody", "users"} {
			if g, err := user.LookupGroup(name); err == nil && !slices.Contains(ownGroups(t), atoi(t, g.Gid)) {
				groups = append(groups, struct{ kind, group string }{"name", name})
				break
			}
		}
	} else if g, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil {
		groups = append(groups, struct{ kind, group string }{"name", g.Name})
	}
	for _, c := range groups {
		t.Run(c.kind, func(t *testing.T) {
			want := gid
			if c.kind == "name" {
				g, err := user.LookupGroup(c.group)
				if err != nil {
					t.Fatal(err)
				}
				want = atoi(t, g.Gid)
			}
			socket := filepath.Join(scratchDir(t), "run", "api.sock")
			startGroupedCore(t, socket, "--socket", socket, "--socket-group", c.group, "--state-dir",
				filepath.Join(filepath.Dir(filepath.Dir(socket)), "state"), "--allow-uid", strconv.Itoa(os.Getuid()))
			// Then the socket is 0660 and its folder 0750, both the group's: its members can connect, and the uid check decides
			wantModeAndGroup(t, socket, 0o660, want)
			wantModeAndGroup(t, filepath.Dir(socket), 0o750, want)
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
		// Given a group name the host does not know, Core does not start: a usage error that says why
		{"unknown group", `pfb-core: --socket-group "pfb-no-such-group": group: unknown group pfb-no-such-group`,
			[]string{"--socket", "api.sock", "--socket-group", "pfb-no-such-group"}},
		// Given chown's "no change" gid, there is no group to give the socket to
		{"no-change gid", `pfb-core: --socket-group "4294967295": `, []string{"--socket", "api.sock", "--socket-group", "4294967295"}},
		// Given a number past the gids, it is not taken for a smaller one
		{"gid out of range", `pfb-core: --socket-group "4294967296": `, []string{"--socket", "api.sock", "--socket-group", "4294967296"}},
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

func TestSocketGroupRefusesASocketBesideTheState(t *testing.T) {
	// Given a socket whose folder is the state directory or inside it, the group would reach Core's state: Core does not start
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	for _, rel := range []string{"api.sock", filepath.Join("run", "api.sock")} {
		t.Run(rel, func(t *testing.T) {
			state := filepath.Join(scratchDir(t), "state")
			socket := filepath.Join(state, rel)
			var stderr bytes.Buffer
			args := []string{"--socket", socket, "--state-dir", state, "--socket-group", strconv.Itoa(os.Getegid())}
			if code := run(stopped, args, &stderr); code != 2 || !strings.Contains(stderr.String(), "pfb-core: --socket-group needs a --socket outside --state-dir") {
				t.Errorf("run %v = %d, stderr %q; want 2 and the reason", args, code, stderr.String())
			}
			if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the state directory %s was made (%v); a refused start touches nothing", state, err)
			}
		})
	}
}

func TestSocketGroupLeavesARefusedSocketPathsFolderPrivate(t *testing.T) {
	// Given a regular file at the socket path, Core refuses the path and the folder stays the server's alone (0700)
	gid := socketGroup(t)
	dir := filepath.Join(scratchDir(t), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "api.sock")
	if err := os.WriteFile(socket, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	if code := run(stopped, []string{"--socket", socket, "--socket-group", strconv.Itoa(gid), "--state-dir",
		filepath.Join(filepath.Dir(dir), "state")}, &stderr); code != 1 || !strings.Contains(stderr.String(), "exists and is not a socket") {
		t.Errorf("run = %d, stderr %q; want 1 and the reason", code, stderr.String())
	}
	if got, _ := os.ReadFile(socket); string(got) != "keep me" {
		t.Errorf("the file at the socket path was changed: %q", got)
	}
	wantModeAndGroup(t, dir, 0o700, os.Getegid())
}

func TestSocketGroupDoesNotStopTheMoveOfEarlierData(t *testing.T) {
	// Given --move-earlier with the daemon's flags, a socket group the host cannot resolve yet is not looked up: the move runs
	state := filepath.Join(scratchDir(t), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"--move-earlier", "--state-dir", state, "--socket-group", "pfb-no-such-group"}, &stderr); code != 0 {
		t.Errorf("run = %d, stderr %q; want 0", code, stderr.String())
	}
}

func TestSocketGroupRefusesAGroupCoreIsNotIn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a file to any group")
	}
	if slices.Contains(ownGroups(t), 0) {
		t.Skip("the test's user is in group 0; the test needs a group it is not in")
	}
	// Given a group Core's user is not a member of (root's), and a socket an earlier server left, Core cannot give the
	// socket to the group and does not start; no socket is left and the folder stays private. A cancelled context: a run
	// that wrongly starts stops at once
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	dir := filepath.Join(scratchDir(t), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "api.sock")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	var stderr bytes.Buffer
	code := run(stopped, []string{"--socket", socket, "--socket-group", "0", "--state-dir", filepath.Join(filepath.Dir(dir), "state")}, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "cannot give") {
		t.Errorf("run = %d, stderr %q; want 1 and the reason", code, stderr.String())
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Errorf("a socket %s is left behind", socket)
	}
	wantModeAndGroup(t, dir, 0o700, os.Getegid())
}
