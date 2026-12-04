package dns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The control socket in the gateway's life: bound while it is still root, reported before it says ready, and kept when it
// gives root up.

func ctlConfig(t *testing.T) (config, *capture, string) {
	t.Helper()
	cfg, logs := lifecycleConfig(t)
	path, _ := goodPEM(t)
	sock := filepath.Join(shortTempDir(t), "run", "ctl.sock")
	cfg.dotListen, cfg.dotPort, cfg.tlsPEM, cfg.ctlSocket = cfg.listen, freePort(t), path, sock
	return cfg, logs, sock
}

// Reported with the other sockets, before `ready upstream`: whoever waits for readiness may push at once.
func TestTheControlSocketIsReportedBeforeReady(t *testing.T) {
	cfg, logs, sock := ctlConfig(t)
	srv, err := startBound(cfg, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.shutdown()
	text := logs.text()
	at, ready := strings.Index(text, "control socket "+sock), strings.Index(text, "ready upstream")
	if at < 0 || ready < at {
		t.Fatalf("`control socket %s` must be reported before `ready upstream`:\n%s", sock, text)
	}
}

// A control socket that cannot be made costs the renewal, not the service: the reason is logged once, the certificate that
// was read at start keeps being served, and plain DNS is untouched.
func TestAControlSocketThatCannotBeBoundIsLoggedAndTheTLSTransportsServe(t *testing.T) {
	cfg, logs, _ := ctlConfig(t)
	blocker := filepath.Join(shortTempDir(t), "afile")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.ctlSocket = filepath.Join(blocker, "ctl.sock") // a file where the directory goes
	srv, err := startBound(cfg, logs.logf)
	if err != nil {
		t.Fatalf("a control socket that cannot be bound must not stop the gateway: %v", err)
	}
	defer srv.shutdown()
	text := logs.text()
	if n := strings.Count(text, "control socket: "); n != 1 || !strings.Contains(text, "cannot be renewed without a restart") {
		t.Fatalf("want one line saying the certificate cannot be renewed without a restart, got %d:\n%s", n, text)
	}
	if !strings.Contains(text, "listening dot ") {
		t.Fatalf("the certificate read at start must still be served over DoT:\n%s", text)
	}
}
