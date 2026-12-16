package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Issue #4450: Core's logs left the package's log folder for Core's own. At start Core moves the ones an earlier install kept
// there (--log-from), once: a log Core already has is kept, and the shared logs (pfblockerng.log, error.log, extras.log) stay
// the driver's.
func TestCoreMovesItsOwnLogsFromTheOldFolder(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	for name, content := range map[string]string{"dnsbl.log": "old dnsbl\n", "dns_reply.log": "old reply\n", "py_error.log": "old py\n",
		"dnsbl_parsed_error.log": "old dnsbl parse\n", "ip_parsed_error.log": "old ip parse\n", "maxmind_ver": "old ver\n",
		"pfblockerng.log": "driver\n", "error.log": "driver errors\n", "extras.log": "driver extras\n"} {
		if err := os.WriteFile(filepath.Join(from, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "dns_reply.log"), []byte("Core's own\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	moveCoreLogs(from, dir, t.Logf)

	for name, want := range map[string]string{"dnsbl.log": "old dnsbl\n", "py_error.log": "old py\n",
		"dnsbl_parsed_error.log": "old dnsbl parse\n", "ip_parsed_error.log": "old ip parse\n", "maxmind_ver": "old ver\n",
		"dns_reply.log": "Core's own\n"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
			t.Errorf("Core's %s = %q, %v; want %q", name, b, err, want)
		}
	}
	for _, name := range []string{"dnsbl.log", "py_error.log", "dnsbl_parsed_error.log", "ip_parsed_error.log", "maxmind_ver"} {
		if _, err := os.Lstat(filepath.Join(from, name)); !os.IsNotExist(err) {
			t.Errorf("the old %s is still there after the move: %v", name, err)
		}
	}
	for _, name := range []string{"pfblockerng.log", "error.log", "extras.log", "dns_reply.log"} {
		if _, err := os.Stat(filepath.Join(from, name)); err != nil {
			t.Errorf("%s left the old folder: %v", name, err)
		}
	}
	for _, name := range []string{"pfblockerng.log", "error.log", "extras.log"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("the driver's %s was copied into Core's folder", name)
		}
	}
}

// Issue #4725: the firewall events' logs were the PHP daemon's. Core writes them now, and goes on with the rows that are there.
func TestCoreTakesOverTheLogsOfTheFirewallEvents(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	logs := []string{"ip_block.log", "ip_permit.log", "ip_match.log", "unified.log"}
	for _, name := range logs {
		writeFile(t, filepath.Join(from, name), "an earlier row of "+name+"\n")
	}

	moveCoreLogs(from, dir, t.Logf)

	for _, name := range logs {
		if got := readFile(t, filepath.Join(dir, name)); got != "an earlier row of "+name+"\n" {
			t.Errorf("Core's %s = %q, want the earlier row", name, got)
		}
		if _, err := os.Lstat(filepath.Join(from, name)); !os.IsNotExist(err) {
			t.Errorf("the old %s is still there: %v", name, err)
		}
	}
}

// A link in the old folder is never followed: its target is not copied, and it stays where it is.
func TestCoreMovesNoLinkFromTheOldFolder(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("not a log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(from, "dnsbl.log")); err != nil {
		t.Fatal(err)
	}

	moveCoreLogs(from, dir, t.Logf)

	if _, err := os.Lstat(filepath.Join(dir, "dnsbl.log")); !os.IsNotExist(err) {
		t.Errorf("a link's target was copied into Core's folder: %v", err)
	}
	if b, err := os.ReadFile(secret); err != nil || string(b) != "not a log\n" {
		t.Errorf("the link's target = %q, %v", b, err)
	}
}

// Core moves them at start, before anything of its own writes a log.
func TestCoreStartsWithTheLogsOfTheOldFolder(t *testing.T) {
	dir := scratchDir(t)
	old, logs := filepath.Join(dir, "old"), filepath.Join(dir, "core")
	for _, d := range []string{old, logs} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(old, "dnsbl.log"), []byte("old dnsbl\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	startCore(t, dir, "--log-dir", logs, "--log-from", old)

	if b, err := os.ReadFile(filepath.Join(logs, "dnsbl.log")); err != nil || string(b) != "old dnsbl\n" {
		t.Errorf("Core's dnsbl.log = %q, %v", b, err)
	}
}

// A moved log keeps its mode: a reader the old log admitted reads the moved one too.
func TestAMovedLogKeepsItsMode(t *testing.T) {
	from, dir := t.TempDir(), t.TempDir()
	src := filepath.Join(from, "dnsbl.log")
	if err := os.WriteFile(src, []byte("row\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0o644); err != nil {
		t.Fatal(err)
	}

	moveCoreLogs(from, dir, t.Logf)

	info, err := os.Stat(filepath.Join(dir, "dnsbl.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("the moved log's mode = %v, want 0644", info.Mode().Perm())
	}
}
