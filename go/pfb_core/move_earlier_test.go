package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #4229: Core runs as its own user, which cannot rename out of the root-owned folders 4.0 kept Core's data in. So before
// Core first runs unprivileged, the Outpost runs `pfb-core --move-earlier CORE-ARGS...` as root: it makes the moves Core's
// start makes (--db-from, --dns-stats-from, --log-from, --geoip-from) and exits, serving nothing.
func earlierLayout(t *testing.T) (root string, args []string) {
	t.Helper()
	root = scratchDir(t)
	writeFile(t, filepath.Join(root, "db", "deny", "pfB_PRI1_v4.txt"), "1.2.3.4\n")
	writeFile(t, filepath.Join(root, "db", "settings-4.0.xml"), "root's")
	writeFile(t, filepath.Join(root, "unbound", "pfb_py_dnsbl.sqlite"), "counters")
	writeFile(t, filepath.Join(root, "log", "dnsbl.log"), "blocked\n")
	writeFile(t, filepath.Join(root, "log", "pfblockerng.log"), "the driver's\n")
	writeFile(t, filepath.Join(root, "GeoIP", "GeoLite2-Country.mmdb"), "mmdb")
	if err := os.Mkdir(filepath.Join(root, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	// the flags the Outpost hands Core, a service's among them
	args = []string{"--state-dir", filepath.Join(root, "state"), "--settings-backend-cmd", "outpost:settings",
		"--update-cmd", "outpost:apply", "--update-loop", "--zoneinfo", "/etc/localtime",
		"--db-dir", filepath.Join(root, "db", "core"), "--db-from", filepath.Join(root, "db"),
		"--dns-host", "--dns-stats-from", filepath.Join(root, "unbound"),
		"--log-dir", filepath.Join(root, "log", "core"), "--log-from", filepath.Join(root, "log"),
		"--geoip-dir", filepath.Join(root, "share", "geoip"), "--geoip-from", filepath.Join(root, "GeoIP")}
	return root, args
}

func TestMoveEarlierMovesWhatAnEarlierInstallKeptAndExitsWithoutServing(t *testing.T) {
	root, args := earlierLayout(t)
	var stderr bytes.Buffer
	if code := run(context.Background(), append([]string{"--move-earlier"}, args...), &stderr); code != 0 {
		t.Fatalf("--move-earlier = %d, want 0; stderr %q", code, stderr.String())
	}
	for path, want := range map[string]string{
		"db/core/deny/pfB_PRI1_v4.txt": "1.2.3.4\n", "db/core/pfb_py_dnsbl.sqlite": "counters", "log/core/dnsbl.log": "blocked\n",
		"share/geoip/GeoLite2-Country.mmdb": "mmdb",
		// root's stay
		"db/settings-4.0.xml": "root's", "log/pfblockerng.log": "the driver's\n",
	} {
		if got := readFile(t, filepath.Join(root, path)); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	for _, gone := range []string{"db/deny", "unbound/pfb_py_dnsbl.sqlite", "log/dnsbl.log", "GeoIP/GeoLite2-Country.mmdb"} {
		if _, err := os.Lstat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s is still there after the move (Lstat: %v)", gone, err)
		}
	}
	if strings.Contains(stderr.String(), "serving") {
		t.Errorf("--move-earlier served: stderr %q", stderr.String())
	}
}

func TestMoveEarlierMovesNothingWhileACoreHoldsTheStateDirectory(t *testing.T) {
	root, args := earlierLayout(t)
	lock, err := lockStateDir(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	var stderr bytes.Buffer
	if code := run(context.Background(), append([]string{"--move-earlier"}, args...), &stderr); code != 1 {
		t.Fatalf("--move-earlier beside a running Core = %d, want 1; stderr %q", code, stderr.String())
	}
	if got := readFile(t, filepath.Join(root, "db", "deny", "pfB_PRI1_v4.txt")); got != "1.2.3.4\n" {
		t.Errorf("the list moved from under a running Core: %q left", got)
	}
}

func TestMoveEarlierNeedsTheStateDirectory(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"--move-earlier", "--db-dir", "/x/core", "--db-from", "/x"}, &stderr); code != 2 {
		t.Fatalf("--move-earlier without --state-dir = %d, want 2; stderr %q", code, stderr.String())
	}
}
