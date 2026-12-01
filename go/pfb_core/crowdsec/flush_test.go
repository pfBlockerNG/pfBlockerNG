package crowdsec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Flush empties the bouncer's tables that exist, and does nothing where pf is not there (a platform without it).
func TestFlushEmptiesTheTablesThatExistAndNeedsNoPf(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	pfctlBin := filepath.Join(dir, "pfctl")
	body := "#!/bin/sh\necho \"$*\" >> " + calls + "\n" +
		"case \"$*\" in '-vvs Tables') printf -- '-pa-r--\\tcrowdsec_v6\\n\\tAddresses:   2\\n-pa-r--\\tpfB_PRI1_v4\\n';; esac\n"
	if err := os.WriteFile(pfctlBin, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	device := filepath.Join(dir, "pf")
	if err := flush(pfctlBin, device); err != nil {
		t.Fatalf("flush without the pf device = %v; want nothing done", err)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Fatal("flush ran pfctl without the pf device")
	}
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := flush(pfctlBin, device); err != nil {
		t.Fatalf("flush = %v", err)
	}
	data, _ := os.ReadFile(calls)
	if got := strings.TrimSpace(string(data)); got != "-vvs Tables\n-t crowdsec_v6 -T flush" {
		t.Fatalf("pfctl calls = %q; want the tables listed, then only crowdsec_v6 (the one that exists) flushed", got)
	}
}

func TestPreflightNeedsPfctlAndTheDevice(t *testing.T) {
	dir := t.TempDir()
	pfctlPath := filepath.Join(dir, "pfctl")
	dev := filepath.Join(dir, "pf")
	if err := preflight(pfctlPath, dev); err == nil || !strings.Contains(err.Error(), pfctlPath) {
		t.Fatalf("preflight without pfctl = %v; want an error naming it", err)
	}
	if err := os.WriteFile(pfctlPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := preflight(pfctlPath, dev); err == nil || !strings.Contains(err.Error(), dev) {
		t.Fatalf("preflight without the device = %v; want an error naming it", err)
	}
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflight(pfctlPath, dev); err != nil {
		t.Fatalf("preflight with both = %v", err)
	}
	if err := os.Chmod(pfctlPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflight(pfctlPath, dev); err == nil {
		t.Fatal("preflight accepted a pfctl that is not executable")
	}
}
