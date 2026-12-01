package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// postAsync posts method in the background: its reply, or the error that ended it, arrives on the channel.
func (c *runningCore) postAsync(method, body string) <-chan reply {
	out := make(chan reply, 1)
	go func() {
		resp, err := c.client.Post("http://pfb-core/v1/"+method, "application/json", strings.NewReader(body))
		if err != nil {
			out <- reply{body: []byte(err.Error())}
			return
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		out <- reply{status: resp.StatusCode, body: got}
	}()
	return out
}

// holdSnapshot makes the snapshot file a FIFO: a boot of the gateway's decider waits on it until let returns.
func holdSnapshot(t *testing.T, path string) (let func()) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	let = sync.OnceFunc(func() { // the boot reads an empty file, which it refuses: it serves on without the DNSBL
		go func() { // the open waits for the boot to open the FIFO; one that never comes ends with the test binary
			if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
				_ = f.Close()
			}
		}()
	})
	t.Cleanup(let)
	return let
}

// issue #4303: RestartDNS answers once the restart is under way: the gateway that served is stopped (its ready file gone, which is
// what the caller then waits on), and the next one boots in the background, however long its DNSBL takes to load.
func TestRestartDNSAnswersOnceTheOldGatewayStoppedAndBootsTheNextInTheBackground(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir)
	ready := filepath.Join(dir, "ready")
	if _, err := os.Stat(ready); err != nil {
		t.Fatalf("before: the serving gateway has no ready file: %v", err)
	}
	let := holdSnapshot(t, h.snapshot)
	flags, err := json.Marshal(map[string]any{"requestId": "r1", "args": gatewayFlags(t, dir)})
	if err != nil {
		t.Fatal(err)
	}

	// When the gateway is restarted while the next decider's boot waits on its snapshot
	answered := h.postAsync("RestartDNS", string(flags))

	// Then Core answers before that boot ends, with the old gateway stopped
	select {
	case got := <-answered:
		if got.status != 200 || string(got.body) != "{}\n" && string(got.body) != "{}" {
			t.Fatalf("RestartDNS = %d %s, want 200 {}", got.status, got.body)
		}
	case <-time.After(watchdog):
		t.Fatalf("RestartDNS did not answer while the next gateway booted; Core's log:\n%s", h.stderr.String())
	}
	if _, err := os.Stat(ready); !os.IsNotExist(err) {
		t.Errorf("at the reply the stopped gateway's ready file is still there: %v", err)
	}

	// And once the boot can go on, the next gateway serves
	let()
	waitFor(t, func() bool { return strings.Count(h.stderr.String(), "ready upstream ") == 2 })
	h.addr = lastListener(t, h.runningCore)
	if !h.forwarded("free.example") {
		t.Errorf("the restarted gateway does not forward: %v", h.ask("free.example", 1))
	}
}
