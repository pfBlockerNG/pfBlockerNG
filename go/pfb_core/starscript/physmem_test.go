package starscript

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The child's ceiling is taken from the box's own physical memory, in bytes: MemTotal on Linux, and on FreeBSD what
// `sysctl -n hw.physmem` prints (read by the tool, not the same Go call, so a unit error shows); unknown, 0, elsewhere.
func TestTheChildReadsTheBoxsPhysicalMemoryInBytes(t *testing.T) {
	var want int64
	switch runtime.GOOS {
	case "linux":
		file, err := os.Open("/proc/meminfo")
		if err != nil {
			t.Skipf("no /proc/meminfo: %v", err)
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			if fields := strings.Fields(scanner.Text()); len(fields) == 3 && fields[0] == "MemTotal:" && fields[2] == "kB" {
				kib, err := strconv.ParseInt(fields[1], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				want = kib * 1024
			}
		}
	case "freebsd":
		out, err := exec.Command("/sbin/sysctl", "-n", "hw.physmem").Output()
		if err != nil {
			t.Fatal(err)
		}
		if want, err = strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err != nil {
			t.Fatal(err)
		}
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "freebsd") && want <= 0 {
		t.Fatalf("no physical memory size found to compare with")
	}
	if got := physicalMemory(); got != want {
		t.Errorf("physicalMemory() = %d, want %d bytes", got, want)
	}
}

// A box whose physical memory cannot be read keeps the 2 GiB ceiling, and the child says so on its log, so that a small box
// left at 2 GiB is visible; a box whose memory is read says nothing of it.
func TestTheChildSaysSoWhenThePhysicalMemoryIsUnknown(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "x.star")
	if err := os.WriteFile(script, []byte("def transform():\n    return [\"ok\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		physical int64
		said     bool
	}{{0, true}, {4 << 30, false}} {
		t.Run(strconv.FormatInt(tc.physical, 10), func(t *testing.T) {
			req, _ := json.Marshal(Request{Script: script, Dirs: []string{dir}, Call: "transform", Args: json.RawMessage("[]")})
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), injectedPhysicalMemory+"="+strconv.FormatInt(tc.physical, 10))
			cmd.Stdin = bytes.NewReader(req)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil || stdout.String() != `["ok"]` {
				t.Fatalf("physical %d: %v, stdout %q (log %.300q), want the script run", tc.physical, err, stdout.String(), stderr.String())
			}
			said := strings.Contains(stderr.String(), "physical memory is unknown, so its memory ceiling is 2147483648")
			if said != tc.said {
				t.Errorf("physical %d: log %q, want the unknown memory named: %v", tc.physical, stderr.String(), tc.said)
			}
		})
	}
}
