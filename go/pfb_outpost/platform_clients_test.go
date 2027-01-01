package main

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// clientFacts is factsReply with the aliases and Schedules Group Policies point at.
func clientFacts(more string) string { return strings.TrimSuffix(factsReply(""), "}") + more + "}" }

// Scenario (#1621): the settings job's reply gives the document its aliases and Schedules; one it leaves out, and facts that
// cannot be read, fail the section, so that Core keeps what it has.
func TestTheFactsCarryAliasesAndSchedules(t *testing.T) {
	reply, fail := clientFacts(`,"aliases":{"Kids":["192.0.2.0/28"],"Empty":[]},"schedules":{"Work":[{"position":"1,2","hour":"8:00-17:00"}]}`), error(nil)
	src := newPlatformSource(func() ([]byte, error) { return []byte(reply), fail }, func() bool { return true }, t.Logf)
	src.readFacts(false)
	a, s := src.doc.Aliases, src.doc.Schedules
	if _, empty := a.Aliases["Empty"]; a.State != platform.Loaded || !empty || len(a.Aliases["Kids"]) != 1 || a.Aliases["Kids"][0].String() != "192.0.2.0/28" {
		t.Errorf("the aliases = %+v; want Kids with 192.0.2.0/28 and Empty with nothing, loaded", a)
	}
	if s.State != platform.Loaded || len(s.Schedules["Work"]) != 1 || s.Schedules["Work"][0] != (platform.ScheduleRange{Position: "1,2", Hour: "8:00-17:00"}) {
		t.Errorf("the Schedules = %+v; want Work with 1,2 8:00-17:00, loaded", s)
	}
	reply = clientFacts(`,"schedules":{}`)
	if changed, _ := src.readFacts(false); !changed || src.doc.Aliases.State != platform.Failed || src.doc.Schedules.State != platform.Loaded || src.doc.DNS.Resolver.State != platform.Loaded {
		t.Errorf("a reply without aliases = changed %t, %+v %+v, the resolver %v; want a change, and only the aliases failed", changed, src.doc.Aliases, src.doc.Schedules,
			src.doc.DNS.Resolver.State)
	}
	fail = errors.New("down")
	src.readFacts(false)
	if src.doc.Aliases.State != platform.Failed || src.doc.Schedules.State != platform.Failed || src.doc.Schedules.Schedules != nil {
		t.Errorf("facts that cannot be read = %+v %+v; want both failed", src.doc.Aliases, src.doc.Schedules)
	}
}

// Scenario (#1621): an alias or a Schedule edited in pfSense reloads the filter, and PHP's FilterReloaded then has the facts read
// again, without holding the notice back for it.
func TestFilterReloadedHasTheFactsReadAgain(t *testing.T) {
	var reads atomic.Int32
	release := make(chan struct{})
	src := newPlatformSource(func() ([]byte, error) {
		if reads.Add(1) > 1 {
			<-release
		}
		return []byte(factsReply("")), nil
	}, func() bool { return true }, t.Logf)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go src.run(ctx)
	<-src.ready
	h := (&supervisor{platform: src, logf: t.Logf}).proxy()
	func() {
		defer func() { // Core is down: the proxy aborts the request once it forwards it
			if r := recover(); r != http.ErrAbortHandler {
				t.Errorf("the proxy ended with %v", r)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/FilterReloaded", strings.NewReader("{}")))
	}()
	defer func() {
		if t.Failed() {
			t.Logf("the facts were read %d times, want 2", reads.Load())
		}
	}()
	waitUntil(t, func() bool { return reads.Load() == 2 }) // the notice was forwarded while this read is still held
	close(release)
}

// Scenario (#1621): Core's neighbours request is answered with the kernel's table as read now; a table that cannot be read and a
// request that carries data are refused.
func TestTheNeighboursRequestReadsTheTable(t *testing.T) {
	defer func(f func() (map[netip.Addr]link.Neighbour, error)) { readNeighbours = f }(readNeighbours)
	ask := func() (map[netip.Addr]link.Neighbour, error) {
		mine, theirs, err := link.Pair()
		if err != nil {
			t.Fatal(err)
		}
		go serveJobs(mine, t.TempDir(), localFeeds{}, nil, nil, t.Logf)
		c, err := net.FileConn(theirs)
		_ = theirs.Close()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(t.Context(), watchdogWait)
		defer cancel()
		return link.AskNeighbours(ctx, c.(*net.UnixConn))
	}
	want := map[netip.Addr]link.Neighbour{netip.MustParseAddr("192.0.2.7"): {MAC: "02:00:00:00:00:01", Interface: "igb1"}}
	readNeighbours = func() (map[netip.Addr]link.Neighbour, error) { return want, nil }
	if got, err := ask(); err != nil || !maps.Equal(got, want) {
		t.Errorf("the neighbours = %v, %v; want %v", got, err, want)
	}
	readNeighbours = func() (map[netip.Addr]link.Neighbour, error) { return nil, errors.New("no table") }
	if got, err := ask(); err == nil || !strings.Contains(err.Error(), "no table") {
		t.Errorf("a table that cannot be read = %v, %v; want the reason", got, err)
	}
}
