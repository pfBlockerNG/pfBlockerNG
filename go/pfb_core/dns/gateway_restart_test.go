package dns

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// issue #4303: Core hosts one gateway. A start that comes while one serves leaves it serving: the one serving keeps its listeners
// and its decider, and no second one is bound beside it.
func TestAStartOnAServingGatewayLeavesItServing(t *testing.T) {
	cfg, logs := lifecycleConfig(t)
	g := &Gateway{cfg: cfg}
	if err := g.Start(decider.Options{}, nil, logs.logf); err != nil {
		t.Fatal(err)
	}
	first := g.srv
	t.Cleanup(func() { first.shutdown() })

	err := g.Start(decider.Options{}, nil, logs.logf)

	if err == nil {
		t.Error("a start over a serving gateway succeeded, want an error")
	}
	if g.srv != first {
		g.srv.shutdown()
		t.Error("a start over a serving gateway replaced it")
	}
}

// closeGatedFrontend is a decider whose Close records "closed" once the test lets it return.
type closeGatedFrontend struct {
	echoFrontend
	release chan struct{}
	record  func(string)
}

func (f closeGatedFrontend) Close() { <-f.release; f.record("closed") }

// issue #4303: a restart in Core's process has no exit to leave the old decider to: the next one boots only once the old one is
// closed, so that two never run side by side, however long the old one takes past the stop's budget.
func TestARestartBootsTheNextDeciderOnlyOnceTheOldOneIsClosed(t *testing.T) {
	cfg, logs := lifecycleConfig(t)
	dir := t.TempDir()
	var mu sync.Mutex
	var events []string
	record := func(e string) { mu.Lock(); events = append(events, e); mu.Unlock() }
	release := make(chan struct{})
	letClose := sync.OnceFunc(func() { close(release) })
	t.Cleanup(letClose)
	cfg.open = func(decider.Options) (frontend, error) {
		mu.Lock()
		first := len(events) == 0
		mu.Unlock()
		record("open")
		if first {
			return closeGatedFrontend{release: release, record: record}, nil
		}
		return echoFrontend{}, nil
	}
	// The stop's budget runs out at once: the old decider is still closing when the stop returns
	cfg.clock.timer = func(time.Duration) (<-chan time.Time, func() bool) {
		expired := make(chan time.Time, 1)
		expired <- time.Time{}
		return expired, func() bool { return true }
	}
	g := &Gateway{cfg: cfg}
	if err := g.Start(decider.Options{}, nil, logs.logf); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(dir, "ready")
	args := []string{"--listen", "127.0.0.1", "--port", "0", "--unbound-conf", cfg.unboundConf, "--tls-pem", filepath.Join(dir, "tls.pem"),
		"--ctl-socket", filepath.Join(dir, "ctl.sock"), "--ready-file", ready}

	if err := g.Restart(args, dir, decider.Options{}, nil, logs.logf); err != nil {
		t.Fatal(err)
	}
	letClose()
	deadline := time.Now().Add(watchdog)
	for _, err := os.Stat(ready); err != nil; _, err = os.Stat(ready) {
		if time.Now().After(deadline) {
			t.Fatalf("STUCK/ENVIRONMENT: the restarted gateway never served; log:\n%s", logs.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(g.Stop)

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"open", "closed", "open"}; !slices.Equal(events, want) {
		t.Errorf("the deciders' boots and closes ran %v, want %v", events, want)
	}
}
