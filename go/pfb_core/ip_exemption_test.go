package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #4706: Core decides what changes on pf. The Alerts page's removal of a suppression or of a Permit entry asks Core
// (RemoveIPExemption), which has the Outpost's iphole job change the live table and its alias file together, under the gate
// Updates take: a suppression's entry is put back into the alert's table, a Permit entry is taken out of its Permit table.
// The page keeps the customlist entry unless Core answers that the table changed (#1505).

func removeExemption(t *testing.T, h *ipHoles, params string) (any, error) {
	t.Helper()
	return ipUnlockMethods(h)["RemoveIPExemption"].call(t.Context(), []byte(params))
}

// Scenario: the removal of a suppression puts its entry back, and of a Permit entry takes it out, through the Outpost alone.
//
// GIVEN Core with its Outpost
// WHEN the page removes the suppression 192.0.2.0/24 of pfB_Abuse_v4, then the Permit entry 192.0.2.9 of pfB_Allow_v4, then
// the IPv6 ones
// THEN the Outpost restores the range into pfB_Abuse_v4 and deletes the address from pfB_Allow_v4, and Core answers done.
func TestRemovingAnIPExemptionHasTheOutpostChangeTheTable(t *testing.T) {
	tables := &fakeTables{}
	h, _ := newHoles(t, holeStore(t), nil, tables, t.TempDir())
	for _, c := range []struct{ params, want string }{
		{`{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v4","entry":"192.0.2.0/24"}`, "restore pfB_Abuse_v4 192.0.2.0/24"},
		{`{"requestId":"b","kind":"permit","table":"pfB_Allow_v4","entry":" 192.0.2.9 "}`, "delete pfB_Allow_v4 192.0.2.9"},
		{`{"requestId":"c","kind":"suppression","table":"pfB_Abuse_v6","entry":"2001:db8::5/128"}`, "restore pfB_Abuse_v6 2001:db8::5/128"},
		{`{"requestId":"d","kind":"permit","table":"pfB_Allow_v6","entry":"2001:db8::9"}`, "delete pfB_Allow_v6 2001:db8::9"},
	} {
		before := len(tables.did())
		if _, err := removeExemption(t, h, c.params); err != nil {
			t.Fatalf("%s: %v, want done", c.params, err)
		}
		if got := tables.did()[before:]; !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: the Outpost ran %q, want %q", c.params, got, c.want)
		}
	}
}

// Scenario: while an Update runs, Core changes no table and says so; the page keeps the customlist entry.
func TestRemovingAnIPExemptionWhileAnUpdateRunsIsRefusedAndChangesNothing(t *testing.T) {
	gate, _ := runningUpdate(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, holeStore(t), gate, tables, t.TempDir())

	_, err := removeExemption(t, h, `{"requestId":"a","kind":"permit","table":"pfB_Allow_v4","entry":"192.0.2.9"}`)

	var refused *apiError
	if !errors.As(err, &refused) || refused.Code != codeConflict || !strings.Contains(refused.Message, "an Update or another change holds the tables") {
		t.Errorf("the removal = %v, want conflict: an Update or another change holds the tables", err)
	}
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q while an Update runs", got)
	}
}

// Scenario: the Outpost does not change the table, so Core says why and the page keeps the customlist entry.
//
// GIVEN the Outpost busy (another pass holds the feed-pass lock), away, or refusing the change
// WHEN the page removes a Permit entry
// THEN Core answers conflict for the busy lock (a later try can succeed) and unavailable with the reason otherwise.
func TestRemovingAnIPExemptionTheOutpostDoesNotCarryOutSaysWhy(t *testing.T) {
	for _, c := range []struct {
		fail error
		code string
		says string
	}{
		{fmt.Errorf("the Outpost's delete of 192.0.2.9 in pfB_Allow_v4: %w", errIPHoleBusy), codeConflict, "feed-pass lock"},
		{fmt.Errorf("the Outpost's delete of 192.0.2.9 in pfB_Allow_v4: %w", process.ErrUnreachable), codeUnavailable, "pfB_Allow_v4"},
		{errors.New("the Outpost's delete of 192.0.2.9 in pfB_Allow_v4: exit status 1: pfctl: Table does not exist."), codeUnavailable, "Table does not exist"},
	} {
		tables := &fakeTables{fail: c.fail}
		h, _ := newHoles(t, holeStore(t), nil, tables, t.TempDir())

		_, err := removeExemption(t, h, `{"requestId":"a","kind":"permit","table":"pfB_Allow_v4","entry":"192.0.2.9"}`)

		var refused *apiError
		if !errors.As(err, &refused) || refused.Code != c.code || !strings.Contains(refused.Message, c.says) {
			t.Errorf("Outpost %v: the removal = %v, want %s saying %q", c.fail, err, c.code, c.says)
		}
	}
}

// A request outside the method's rules is refused before any job runs, and so is one to a Core without its resource store.
func TestRemovingAnIPExemptionOutsideTheRulesIsRefused(t *testing.T) {
	tables := &fakeTables{}
	h, _ := newHoles(t, holeStore(t), nil, tables, t.TempDir())
	for params, field := range map[string]string{
		`{"requestId":"a","kind":"unlock","table":"pfB_Abuse_v4","entry":"192.0.2.1"}`:             "kind",
		`{"requestId":"a","kind":"permit","table":"crowdsec_blacklists","entry":"192.0.2.1"}`:      "table",
		`{"requestId":"a","kind":"permit","table":"pfB_Allow_v6","entry":"192.0.2.1"}`:             "table",
		`{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v4","entry":"192.0.2.0/33"}`:     "entry",
		`{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v4","entry":"fe80::1%em0"}`:      "entry",
		`{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v6","entry":"::ffff:192.0.2.1"}`: "entry",
		`{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v4"}`:                            "entry",
	} {
		_, err := removeExemption(t, h, params)
		var refused *apiError
		if !errors.As(err, &refused) || refused.Code != codeInvalidArgument || len(refused.FieldErrors) == 0 || refused.FieldErrors[0].Field != field {
			t.Errorf("%s: %v, want invalid_argument naming %s", params, err, field)
		}
	}
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q for a refused request", got)
	}

	_, err := removeExemption(t, nil, `{"requestId":"a","kind":"permit","table":"pfB_Allow_v4","entry":"192.0.2.9"}`)
	var refused *apiError
	if !errors.As(err, &refused) || refused.Code != codeUnavailable {
		t.Errorf("without a resource store: %v, want unavailable", err)
	}
}

// Scenario: Core answers within the page's wait, so the page never reports a failure for a removal Core then carries out.
//
// GIVEN a Set whose punch holds the ledger while the Outpost runs it
// WHEN the page removes a Permit entry
// THEN Core answers conflict at once and runs no job for it, also after the punch ends.
func TestRemovingAnIPExemptionWhileAnotherChangeHoldsTheTablesIsRefusedAtOnce(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	punching, release := make(chan struct{}), make(chan struct{})
	tables := &fakeTables{}
	tables.seen = func(op, _, _ string) {
		if op == "punch" {
			close(punching)
			<-release
		}
	}
	h, _ := newHoles(t, holeStore(t), nil, tables, t.TempDir())
	set := make(chan error, 1)
	go func() {
		_, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}})
		set <- err
	}()
	select {
	case <-punching:
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the Set's punch did not start within the %v watchdog", watchdog)
	}

	answer := make(chan error, 1)
	go func() {
		_, err := removeExemption(t, h, `{"requestId":"a","kind":"permit","table":"pfB_Allow_v4","entry":"192.0.2.9"}`)
		answer <- err
	}()
	var err error
	select {
	case err = <-answer:
	case <-time.After(watchdog):
		close(release)
		t.Fatalf("STUCK: the removal waited for the Set's punch past the %v watchdog", watchdog)
	}
	close(release)
	<-set

	var refused *apiError
	if !errors.As(err, &refused) || refused.Code != codeConflict || !strings.Contains(refused.Message, "ask again after it") {
		t.Errorf("the removal = %v, want conflict: ask again after it", err)
	}
	if got := tables.did(); slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, "delete") }) {
		t.Errorf("the Outpost ran %q: a removal Core refused ran its job", got)
	}
}

// A range is sent to the Outpost as its network, and an IPv4-mapped range is refused like an IPv4-mapped address.
func TestRemovingAnIPExemptionSendsARangeAsItsNetwork(t *testing.T) {
	tables := &fakeTables{}
	h, _ := newHoles(t, holeStore(t), nil, tables, t.TempDir())
	if _, err := removeExemption(t, h, `{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v4","entry":"192.0.2.5/24"}`); err != nil {
		t.Fatal(err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"restore pfB_Abuse_v4 192.0.2.0/24"}) {
		t.Errorf("the Outpost ran %q, want the /24's network restored", got)
	}
	_, err := removeExemption(t, h, `{"requestId":"a","kind":"suppression","table":"pfB_Abuse_v6","entry":"::ffff:192.0.2.0/120"}`)
	var refused *apiError
	if !errors.As(err, &refused) || refused.Code != codeInvalidArgument || refused.FieldErrors[0].Field != "entry" {
		t.Errorf("an IPv4-mapped range: %v, want invalid_argument naming entry", err)
	}
}
