package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/unboundacl"
)

// aclsOf is the acls section as the document carries it.
func aclsOf(t *testing.T, d platform.Document) string {
	t.Helper()
	b, err := json.Marshal(d.DNS.ACLs)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// replaceConf writes conf in one step: a poll between os.WriteFile's truncation and its write would tell Core before the rows are there.
func replaceConf(t *testing.T, conf, content string) {
	t.Helper()
	if err := os.WriteFile(conf+".new", []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(conf+".new", conf); err != nil {
		t.Fatal(err)
	}
}

// Scenario (#4448): the Outpost walks the Resolver's config, and the document carries its ACL as rows in Core's vocabulary: of
// Unbound's actions only deny and refuse act, every other one and an implicit-allow netblock allow. When the config is rewritten,
// the next walk puts the new rows in the document and Core is told.
func TestTheDocumentCarriesTheResolversACLAndItsRewrites(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	write := func(content string) { replaceConf(t, conf, "server:\n"+content) }
	write("\taccess-control: 192.0.2.0/24 allow\n\taccess-control: 0.0.0.0/0 refuse\n\taccess-control: 2001:db8::/32 deny\n" +
		"\taccess-control: 198.51.100.0/24 allow_snoop\n\taccess-control: 10.0.0.0/8 refuse_non_local\n\taccess-control-view: 203.0.113.0/24 lan\n")
	var told sync.Once
	toldCh := make(chan struct{})
	src := newPlatformSource(func() ([]byte, error) { return []byte(factsReply("")), nil },
		func() bool { told.Do(func() { close(toldCh) }); return true }, t.Logf)
	src.unboundConf, src.aclEvery = conf, 10*time.Millisecond
	runPlatform(t, src)

	d, err := askPlatform(t, src)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"state":"loaded","rows":[{"netblock":"0.0.0.0/0","action":"refuse"},{"netblock":"10.0.0.0/8","action":"allow"},` +
		`{"netblock":"192.0.2.0/24","action":"allow"},{"netblock":"198.51.100.0/24","action":"allow"},{"netblock":"203.0.113.0/24","action":"allow"},` +
		`{"netblock":"2001:db8::/32","action":"deny"}]}`
	if got := aclsOf(t, d); got != want {
		t.Fatalf("the acls section = %s\nwant %s", got, want)
	}

	write("\taccess-control: 192.0.2.0/24 refuse\n\taccess-control: ::/0 allow\n")
	select {
	case <-toldCh:
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: Core was not told after the Resolver's config was rewritten")
	}
	if d, err = askPlatform(t, src); err != nil {
		t.Fatal(err)
	}
	want = `{"state":"loaded","rows":[{"netblock":"192.0.2.0/24","action":"refuse"},{"netblock":"::/0","action":"allow"}]}`
	if got := aclsOf(t, d); got != want {
		t.Errorf("after the rewrite the acls section = %s\nwant %s", got, want)
	}
}

// Scenario (#4448): a Resolver config the Outpost cannot read, or none it was given, fails the acls section with a reason that
// names no path; the Outpost's log has the details. Core then keeps its last good ACL, or takes nothing over.
func TestAResolverConfigThatCannotBeReadFailsTheACL(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "unbound.conf")
	for _, c := range []struct{ name, conf, reason, logged string }{
		{"unreadable", missing, "the Resolver's access control cannot be read", missing},
		{"not given", "", "the Resolver's config is not known", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logged strings.Builder
			var mu sync.Mutex
			src := newPlatformSource(func() ([]byte, error) { return []byte(factsReply("")), nil }, func() bool { return true },
				func(f string, a ...any) { mu.Lock(); defer mu.Unlock(); fmt.Fprintf(&logged, f+"\n", a...) })
			src.unboundConf = c.conf
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go src.run(ctx)
			d, err := askPlatform(t, src)
			if err != nil {
				t.Fatal(err)
			}
			if a := d.DNS.ACLs; a.State != platform.Failed || a.Reason != c.reason || len(a.Rows) != 0 {
				t.Errorf("the acls section = %s, want failed with %q", aclsOf(t, d), c.reason)
			}
			mu.Lock()
			defer mu.Unlock()
			if !strings.Contains(logged.String(), c.logged) {
				t.Errorf("the log does not name %q:\n%s", c.logged, logged.String())
			}
		})
	}
}

// Scenario (#4448): a Core that cannot be told is told again on the facts and lease clocks, not on the ACL's one-second clock: a
// hung Core would otherwise log a failed notice each second and hold run up to the notice's timeout each time.
func TestTheACLClockDoesNotRetryAnUntoldCore(t *testing.T) {
	reply := atomic.Value{}
	reply.Store(factsReply(""))
	var tells atomic.Int32
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply.Load().(string)), nil },
		func() bool { tells.Add(1); return false }, t.Logf)
	src.aclEvery = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	<-src.ready
	reply.Store(strings.Replace(factsReply(""), "192.168.1.10", "192.168.1.11", 1))
	src.refresh(ctx)
	waitUntil(t, func() bool { return tells.Load() >= 1 })
	time.Sleep(100 * time.Millisecond) // an absence: twenty ACL clocks, no facts or lease clock
	if n := tells.Load(); n != 1 {
		t.Errorf("Core was told %d times, want 1: the ACL clock must not retry", n)
	}
}

// Scenario (#4448): with the DNS Resolver disabled the platform has no Resolver ACL, so the acls section is absent, whatever
// config is left on disk: Standalone pfB-DNS serves without one, and a stale config from when the Resolver was on is not enforced.
// Turning the Resolver on again puts its walked ACL back.
func TestADisabledResolverHasNoACL(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:\n\taccess-control: 0.0.0.0/0 refuse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var enabled atomic.Bool
	src := newPlatformSource(func() ([]byte, error) {
		reply := factsReply("")
		if !enabled.Load() {
			reply = strings.Replace(reply, `"enabled":true`, `"enabled":false`, 1)
		}
		return []byte(reply), nil
	}, func() bool { return true }, t.Logf)
	for _, c := range []struct{ name, conf string }{{"a stale config", conf}, {"no config", filepath.Join(t.TempDir(), "absent.conf")}} {
		t.Run(c.name, func(t *testing.T) {
			src := newPlatformSource(src.facts, src.notify, t.Logf)
			src.unboundConf = c.conf
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go src.run(ctx)
			d, err := askPlatform(t, src)
			if err != nil {
				t.Fatal(err)
			}
			if a := d.DNS.ACLs; a.State != platform.Absent || len(a.Rows) != 0 {
				t.Errorf("with the Resolver disabled, the acls section = %s, want absent", aclsOf(t, d))
			}
		})
	}

	enabled.Store(true)
	src.unboundConf = conf
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.run(ctx)
	d, err := askPlatform(t, src)
	if err != nil {
		t.Fatal(err)
	}
	if a := d.DNS.ACLs; a.State != platform.Loaded || len(a.Rows) != 1 {
		t.Errorf("with the Resolver enabled, the acls section = %s, want its walked row", aclsOf(t, d))
	}
}

func TestFactsDeferResolverEnablementUntilItsACLSettles(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	replaceConf(t, conf, "access-control: 192.0.2.0/24 deny\n")
	enabled := false
	src := newPlatformSource(func() ([]byte, error) {
		reply := factsReply("")
		if !enabled {
			reply = strings.Replace(reply, `"enabled":true`, `"enabled":false`, 1)
		}
		return []byte(reply), nil
	}, func() bool { return true }, t.Logf)
	src.readFacts(false)
	walker := unboundacl.New(conf, t.Logf)
	src.setACLs(walker)
	replaceConf(t, conf, "access-control: 192.0.2.0/24 refuse\n")
	if !walker.Refresh() || !walker.Settling() {
		t.Fatal("expected the new ACL rows to be staged")
	}
	enabled = true
	src.readFacts(walker.Settling())
	if src.doc.DNS.Resolver.Enabled || src.doc.DNS.ACLs.State != platform.Absent {
		t.Error("the facts read published Resolver enablement while its ACL was settling")
	}
	if !walker.Refresh() || walker.Settling() {
		t.Fatal("expected the new ACL rows to be loaded")
	}
	src.setACLs(walker)
	src.readFacts(walker.Settling())
	if a := src.doc.DNS.ACLs; !src.doc.DNS.Resolver.Enabled || len(a.Rows) != 1 || a.Rows[0].Action != platform.Refuse {
		t.Errorf("the Resolver should be enabled with the settled ACL, got %s", aclsOf(t, src.doc))
	}
}

// Scenario (#4672): the admin enables a disabled Resolver in pfSense, which tells the package nothing, and Unbound starts on port 53. The
// rewritten config has the facts read at once, not at their five-minute clock, so that Core is told and Unbound is moved.
func TestAResolverEnabledInPfSenseIsSeenAtOnce(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	replaceConf(t, conf, "server:\n")
	var enabled atomic.Bool
	told := make(chan struct{}, 1)
	src := newPlatformSource(func() ([]byte, error) {
		reply := factsReply("")
		if !enabled.Load() {
			reply = strings.Replace(reply, `"enabled":true`, `"enabled":false`, 1)
		}
		return []byte(reply), nil
	}, func() bool {
		select {
		case told <- struct{}{}:
		default: // blocked here, run would never end
		}
		return true
	}, t.Logf)
	src.unboundConf, src.aclEvery = conf, 5*time.Millisecond
	runPlatform(t, src)
	if d, err := askPlatform(t, src); err != nil || d.DNS.Resolver.Enabled {
		t.Fatalf("premise: the Resolver is disabled (%v)", err)
	}

	enabled.Store(true)
	replaceConf(t, conf, "server:\n\taccess-control: 192.0.2.0/24 allow\n")
	select {
	case <-told:
	case <-time.After(watchdogWait):
		t.Fatal("STUCK: Core was not told that the Resolver was enabled")
	}
	d, err := askPlatform(t, src)
	if err != nil {
		t.Fatal(err)
	}
	if !d.DNS.Resolver.Enabled || d.DNS.ACLs.State != platform.Loaded || len(d.DNS.ACLs.Rows) != 1 {
		t.Errorf("the Resolver is enabled=%v with the acls section %s, want it enabled with its new row", d.DNS.Resolver.Enabled, aclsOf(t, d))
	}
}

// Scenario (#4672): the settings read for a disabled Resolver's rewritten config finds nothing new for the document but other Kea paths,
// which the document does not hold: the leases are read at once, as after any read of the facts.
func TestNewKeaPathsFoundWithADisabledResolversConfigAreReadAtOnce(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "unbound.conf")
	if err := os.WriteFile(conf, []byte("server:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	off := func(reply string) string { return strings.Replace(reply, `"enabled":true`, `"enabled":false`, 1) }
	reply := atomic.Value{}
	reply.Store(off(factsReply("")))
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply.Load().(string)), nil }, func() bool { return true }, t.Logf)
	src.unboundConf, src.aclEvery, src.leasesEvery = conf, 5*time.Millisecond, time.Hour
	runPlatform(t, src)
	<-src.ready

	reply.Store(off(factsReply(filepath.Join(t.TempDir(), "kea4.sock")))) // nothing listens: the IPv4 family fails
	if err := os.WriteFile(conf, []byte("server:\n# written again\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return src.doc.DNS.DHCP.Leases.V4.State == platform.Failed
	})
}
