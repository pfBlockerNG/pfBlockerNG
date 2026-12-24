package update

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// killer is an Outpost's kill-listed: it records each request's lines and gives answer.
type killer struct {
	mu       sync.Mutex
	requests [][]string
	answer   link.TablesAnswer
	hang     func() // when set, no request is answered: it is called once the list is read, and then Core must hang up
}

// killStates switches Kill States on in fx's settings and has fx's Outpost serve kill-listed.
func (fx *loopFixture) killStates(t *testing.T) *killer {
	t.Helper()
	k := &killer{}
	fx.settings["policy/ip"]["killStates"] = true
	fx.reply(t)
	process.SetLink(linktest.Outpost(t, func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome {
		if j.Name != link.Tables {
			return fx.serveHook(j, ctrl, files)
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		if len(j.Args) != 2 || j.Args[0] != "kill-listed" || len(files) != 1 {
			t.Errorf("the tables request %q with %d descriptors, want kill-listed with its list", j.Args, len(files))
			return link.Outcome{}
		}
		list, err := link.ReadList(files[0], j.Args[1])
		if err != nil {
			t.Errorf("the list: %v", err)
		}
		k.requests = append(k.requests, slices.Collect(strings.Lines(string(list))))
		if k.hang != nil {
			k.hang()
			_, _ = ctrl.Read(make([]byte, 1))
			return link.Outcome{}
		}
		_ = link.WriteTables(ctrl, k.answer)
		return link.Outcome{}
	}, nil))
	return k
}

// sent is each request's lines of kind ("set" or "exempt"), sorted, without it.
func (k *killer) sent(kind string) [][]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out [][]string
	for _, lines := range k.requests {
		values := []string{}
		for _, l := range lines {
			if v, ok := strings.CutPrefix(l, kind+" "); ok {
				values = append(values, strings.TrimSuffix(v, "\n"))
			}
		}
		slices.Sort(values)
		out = append(out, values)
	}
	return out
}

func (fx *loopFixture) logged(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(fx.log.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// groupOf is the group or continent name of the projection id.
func (fx *loopFixture) groupOf(t *testing.T, id, name string) map[string]any {
	t.Helper()
	for _, g := range rows(fx.settings[id]["groups"]) {
		if g["name"] == name {
			return g
		}
	}
	t.Fatalf("%s has no group %s", id, name)
	return nil
}

// While Suppression is off the sets hold the addresses of the suppression lists too, so those end their connections.
func TestTheSuppressionListsExemptOnlyWhileSuppressionIsOn(t *testing.T) {
	for _, on := range []bool{true, false} {
		fx := newLoopFixture(t)
		fx.everySetKind(t)
		fx.settings["ingest"]["suppression"] = on
		fx.settings["policy/ip"]["suppressionV4"] = []any{map[string]any{"cidr": "93.184.216.0/24"}}
		fx.settings["policy/ip"]["suppressionV6"] = []any{map[string]any{"cidr": "2606:4700:8::/48"}}
		k := fx.killStates(t)
		if _, err := fx.run(t, manual()); err != nil {
			t.Fatal(err)
		}
		got := k.sent("exempt")
		if len(got) != 1 || !slices.Contains(got[0], "10.0.0.0/8") {
			t.Fatalf("Suppression %v: exempt = %q, want one request with the private ranges", on, got)
		}
		for _, cidr := range []string{"93.184.216.0/24", "2606:4700:8::/48"} {
			if slices.Contains(got[0], cidr) != on {
				t.Errorf("Suppression %v: %s exempt: %v", on, cidr, !on)
			}
		}
	}
}

// #4931: WHEN an Update loaded sets of every kind with Kill States on THEN the Outpost is asked once to test the Deny sets whose
// list does not have States Removal off, and to leave out the private and similar ranges, the suppression lists and the Permit
// lists' own entries.
func TestAnUpdateAsksForTheConnectionsOfItsDenySets(t *testing.T) {
	fx := newLoopFixture(t)
	fx.everySetKind(t)
	cc := filepath.Join(fx.geoip, "cc")
	mkdirs(t, cc)
	for name, text := range map[string]string{".geoip_isos": "ZA\nFR\nUS\n", "ZA_v4.txt": "93.184.220.0/24\n", "ZA_v6.txt": "2606:4700:1::/48\n",
		"FR_v4.txt": "93.184.221.0/24\n", "US_v4.txt": "93.184.222.0/24\n"} {
		touch(t, filepath.Join(cc, name), text)
	}
	top := fx.groupOf(t, "feeds/geoip", "pfB_NAmerica")
	top["action"], top["listClass"], top["countriesV4"], top["statesRemoval"] = "Deny_Both", "deny", codes([]string{"US"}), false
	fx.groupOf(t, "feeds/ipv4", "By_Deny_Outbound")["statesRemoval"] = false
	fx.groupOf(t, "feeds/ipv4", "Africa")["statesRemoval"] = false  // its id is the continent's, whose own option counts
	fx.groupOf(t, "feeds/ipv4", "DNSBLIP")["statesRemoval"] = false // its id is DNSBLIP's, which has no such option
	fx.settings["feeds/ipv6"]["groups"] = append(fx.settings["feeds/ipv6"]["groups"].([]any),
		map[string]any{"name": "Good", "action": "Permit_Outbound", "listClass": "permit", "updateFrequency": "01hour", "customList": "2606:4700:9::/48\n2606:4700::3"},
		map[string]any{"name": "Closed", "action": "Deny_Both", "listClass": "deny", "updateFrequency": "01hour", "customList": "2606:4700::4", "statesRemoval": false})
	touch(t, filepath.Join(fx.src, "P.txt"), "93.184.223.1\n")
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "Mixed", "action": "Permit_Both", "listClass": "permit",
		"updateFrequency": "01hour", "customList": "93.184.223.2", "feeds": []any{map[string]any{"header": "P", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "P.txt")}}})
	fx.settings["policy/ip"]["suppressionV4"] = []any{map[string]any{"cidr": "93.184.216.0/24"}}
	fx.settings["policy/ip"]["suppressionV6"] = []any{map[string]any{"cidr": "2606:4700:8::/48"}}
	k := fx.killStates(t)
	k.answer.Ended = 3
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ip-set/NAmerica/ipv4", "ip-set/By_Deny_Outbound/ipv4", "ip-set/Closed/ipv6"} {
		if !slices.Contains(requestIDs(fx.request(t)), id) {
			t.Errorf("the apply was not asked to load %s: that its States Removal is off shows nothing", id)
		}
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Mixed/ipv4"); !slices.Equal(got, []string{"93.184.223.1", "93.184.223.2"}) {
		t.Errorf("the Permit set of a feed and a custom list holds %q: that the feed's address is not exempt shows nothing", got)
	}
	sets := []string{"ip-set/Abuse/ipv4", "ip-set/Africa/ipv4", "ip-set/Africa/ipv6", "ip-set/By_Deny_Both/ipv4", "ip-set/By_Deny_Inbound/ipv4",
		"ip-set/DNSBLIP/ipv4", "ip-set/DNSBLIP/ipv6", "ip-set/Six/ipv6", "ip-set/toclean/ipv4"}
	if got := k.sent("set"); len(got) != 1 || !slices.Equal(got[0], sets) {
		t.Errorf("the sets asked for = %q, want once %q", got, sets)
	}
	exempt := append([]string{"93.184.216.0/24", "2606:4700:8::/48", "93.184.218.5", "93.184.218.6", "93.184.218.7", "93.184.219.3", "93.184.219.4", "93.184.223.2",
		"2606:4700:9::/48", "2606:4700::3"}, "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.168.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
	slices.Sort(exempt)
	if got := k.sent("exempt"); len(got) != 1 || !slices.Equal(got[0], exempt) {
		t.Errorf("exempt = %q, want %q", got, exempt)
	}
	if log := fx.logged(t); !strings.Contains(log, "Kill States: ended 3 connections of listed addresses\n") {
		t.Errorf("the log does not tell that 3 connections ended:\n%s", log)
	}
}

// #4931: a row of a Permit list that the apply would not load is not exempt, and does not spoil the request.
func TestOnlyWhatThePermitSetHoldsIsExempt(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "Good", "action": "Permit_Both",
		"listClass": "permit", "updateFrequency": "01hour", "customList": "93.184.218.9"})
	k := fx.killStates(t)
	u := fx.updater(t, manual())
	if err := u.run(); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.db, "original", "Good_custom_v4.parsed.ip"), "0.0.0.0/0\nexample.org\n2001:db8::1\n93.184.218.9\n")
	if err := u.killStates(); err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(slices.Values(append([]string{"93.184.218.9"}, killExempt...)))
	if got := k.sent("exempt"); len(got) != 2 || !slices.Equal(got[1], want) {
		t.Errorf("exempt = %q, want %q the second time", got, want)
	}
}

// #4931: WHEN an Update loaded no set THEN it asks for no connections; one that loaded DNSBLIP's alone asks for those.
func TestOnlyAnUpdateThatLoadedSetsAsksForConnections(t *testing.T) {
	dnsblip := []string{"ip-set/DNSBLIP/ipv4", "ip-set/DNSBLIP/ipv6"}
	both := append([]string{"ip-set/Abuse/ipv4"}, dnsblip...)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, fx *loopFixture)
		req   Request
		want  []string // nil: no request
		fails bool
	}{
		{"loaded", nil, manual(), both, false},
		{"Kill States is off", func(t *testing.T, fx *loopFixture) { fx.settings["policy/ip"]["killStates"] = false }, manual(), nil, false},
		{"deferred", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "75") }, manual(), nil, true},
		{"refused", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "2") }, manual(), nil, true},
		{"failed", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "1") }, manual(), nil, true},
		{"an unreadable result", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "line"), "{") }, manual(), nil, true},
		{"the package is off", func(t *testing.T, fx *loopFixture) { fx.settings["ingest"]["packageDisabled"] = true }, Request{Trigger: "apply"}, nil, false},
		{"DNSBL alone", nil, Request{Trigger: "manual", Scope: "dnsbl"}, dnsblip, false},
		{"DNSBL alone, DNSBLIP an alias", func(t *testing.T, fx *loopFixture) { fx.settings["policy/dnsbl"]["dnsblIpAction"] = "Alias_Deny" },
			Request{Trigger: "manual", Scope: "dnsbl"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			k := fx.killStates(t)
			if tc.setup != nil {
				tc.setup(t, fx)
				fx.reply(t)
			}
			if _, err := fx.run(t, tc.req); (err != nil) != tc.fails {
				t.Fatalf("run = %v, want a failure: %v", err, tc.fails)
			}
			if fx.applyRuns(t) != 1 {
				t.Fatalf("the apply ran %d times, want once", fx.applyRuns(t))
			}
			got := k.sent("set")
			if tc.want == nil && len(got) != 0 || tc.want != nil && (len(got) != 1 || !slices.Equal(got[0], tc.want)) {
				t.Errorf("asked for the connections of %q, want %q", got, tc.want)
			}
		})
	}
}

// #4931: an Update outside the apply window, whose apply loads nothing, asks for nothing.
func TestAnUpdateOutsideTheApplyWindowAsksForNoConnections(t *testing.T) {
	fx := newLoopFixture(t)
	k := fx.killStates(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
	fx.replyPending(t, true)
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}); err != nil {
		t.Fatal(err)
	}
	if fx.request(t)["pendingOutsideWindow"] != true {
		t.Fatal("the second apply ran inside the window: it shows nothing")
	}
	if got := k.sent("set"); len(got) != 1 {
		t.Errorf("%d requests came, want the first Update's one", len(got))
	}
}

// #4931: an Update with nothing to apply asks for nothing, and the one that loads what a failed apply left asks for it.
func TestTheRetryOfAFailedApplyAsksForConnections(t *testing.T) {
	fx := newLoopFixture(t)
	k := fx.killStates(t)
	touch(t, filepath.Join(fx.applyDir, "exit"), "1")
	if _, err := fx.run(t, manual()); err == nil {
		t.Fatal("the Update whose apply failed succeeded")
	}
	if err := os.Remove(filepath.Join(fx.applyDir, "exit")); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second has nothing to apply
		if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := k.sent("set"); fx.applyRuns(t) != 2 || len(got) != 1 {
		t.Errorf("%d applies ran and %d requests came, want 2 and the retry's one", fx.applyRuns(t), len(got))
	}
}

// #4931: WHEN the connections cannot be ended THEN the log and the error log say why and how many ended, or that no answer told it, and
// the Update has succeeded all the same.
func TestAFailedKillStatesIsLoggedAndFailsNoUpdate(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(t *testing.T, fx *loopFixture, k *killer)
		want  string
	}{
		"the Outpost fails": {func(_ *testing.T, _ *loopFixture, k *killer) {
			k.answer = link.TablesAnswer{Err: "cannot test the set pfB_A_v4\nnor pfB_B_v4", Ended: 2}
		},
			"Kill States failed, ended 2 connections of listed addresses: cannot test the set pfB_A_v4; nor pfB_B_v4\n"},
		"the Outpost refuses": {func(_ *testing.T, _ *loopFixture, k *killer) { k.answer = link.TablesAnswer{Err: "refused: a line"} },
			"Kill States failed, ended 0 connections of listed addresses: refused: a line\n"},
		"no Outpost": {func(*testing.T, *loopFixture, *killer) { process.SetLink(nil) }, "Kill States failed, the number of connections ended is not known: "},
		"it does not answer": {func(t *testing.T, _ *loopFixture, k *killer) {
			ctx, cancel := context.WithCancel(t.Context())
			k.hang = cancel
			old := killContext
			killContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
			t.Cleanup(func() { killContext = old })
		}, "Kill States failed, the number of connections ended is not known: "},
		"a custom list that does not read": {func(t *testing.T, fx *loopFixture, _ *killer) {
			fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "Good", "action": "Permit_Both",
				"listClass": "permit", "updateFrequency": "01hour", "customList": "93.184.218.9"})
			mkdirs(t, filepath.Join(fx.db, "original", "Good_custom_v4.parsed.ip")) // a folder in its place
		}, "Kill States failed, ended 0 connections of listed addresses: "},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLoopFixture(t)
			k := fx.killStates(t)
			u := fx.updater(t, manual())
			if err := u.run(); err != nil { // the sets are loaded
				t.Fatal(err)
			}
			tc.setup(t, fx, k)
			u.snap["feeds/ipv4"] = fx.settings["feeds/ipv4"]
			var errorLog strings.Builder
			u.sinks.Errors = &errorLog
			done := make(chan error, 1)
			go func() { done <- u.killStates() }()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("the stage = %v, want no failure of the Update", err)
				}
			case <-time.After(time.Minute):
				t.Fatal("STUCK: Core did not give up on the Outpost")
			}
			if log := fx.logged(t); !strings.Contains(log, tc.want) {
				t.Errorf("the log lacks %q:\n%s", tc.want, log)
			}
			if got := errorLog.String(); !strings.Contains(got, tc.want) {
				t.Errorf("the error log lacks %q:\n%s", tc.want, got)
			}
		})
	}
}
