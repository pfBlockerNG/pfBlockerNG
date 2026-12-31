package settings

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// Scenario (#1621): what Core finds wrong with the settings on this platform joins the faults of the loads in the one notice: told
// when it changes, kept by a load, withdrawn when it is gone, and told again after a notifier that failed.
func TestReportedFaultsJoinTheLoadsFaults(t *testing.T) {
	n := &fakeNotifier{}
	st := loadOnFake(t, newFakeAdapter(t, skipReply(t)), n)
	loaded := n.calls[0]
	last := func(calls int, want []string) {
		t.Helper()
		if len(n.calls) != calls || !reflect.DeepEqual(n.calls[calls-1], want) {
			t.Errorf("the notifier was handed %q, want call %d to be %q", n.calls, calls, want)
		}
	}
	with := append(loaded[:len(loaded):len(loaded)], "the policy does not apply")
	st.Report(with[len(loaded):])
	st.Notify(t.Context())
	last(2, with)
	st.Report(with[len(loaded):])
	st.Notify(t.Context())
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	last(2, with)
	n.err = errors.New("down")
	st.Report(nil)
	st.Notify(t.Context())
	n.err = nil
	st.Report(nil)
	st.Notify(t.Context())
	last(4, loaded)
}

// Scenario (#1621): what the host refuses is refused at a save and at a dry run, for the projections a change names only, and
// nothing is stored. At a dry run the host gets the new values as the ones before too: Core may not have read what the platform holds.
func TestTheHostRefusesValuesThePlatformCannotHold(t *testing.T) {
	st, err := Load(newRefreshBackend(1, map[string]map[string]any{}), Production())
	if err != nil {
		t.Fatal(err)
	}
	var was, now map[string]any
	st.Refuse(func(id string, before, values map[string]any) []FieldError {
		was, now = before, values
		if id == "policy/clients" && len(values["users"].([]any)) > 0 {
			return []FieldError{{Field: "users[0].name", Message: "not here"}}
		}
		return nil
	})
	change := changes(t, `{"policy/clients":{"users":[{"name":"Ann","identifiers":[{"identifier":"192.0.2.7"}]}]}}`)
	_, saved := st.Save(t.Context(), change)
	if reflect.DeepEqual(was, now) {
		t.Errorf("a save gave the host the new values as the ones before: %v", was)
	}
	dry := st.Validate(change)
	if !reflect.DeepEqual(was, now) {
		t.Errorf("a dry run gave the host %v as the values before, want the new ones, %v", was, now)
	}
	for why, err := range map[string]error{"a save": saved, "a dry run": dry} {
		var v *ValidationError
		if !errors.As(err, &v) || !reflect.DeepEqual(v.Fields, []FieldError{{Field: "policy/clients.users[0].name", Message: "not here"}}) {
			t.Errorf("%s = %v, want the host's refusal", why, err)
		}
	}
	if got, _ := st.GetClear("policy/clients"); len(got["users"].([]any)) != 0 {
		t.Errorf("a refused save was stored: %v", got)
	}
	if err := st.Validate(changes(t, `{"dns":{"pfbDnsEnabled":true}}`)); err != nil {
		t.Errorf("a change of another projection = %v", err)
	}
}

// deadlineNotifier records the deadline each call is given.
type deadlineNotifier chan time.Time

func (n deadlineNotifier) Notify(ctx context.Context, _ []string) error {
	deadline, _ := ctx.Deadline()
	n <- deadline
	return nil
}

// Scenario (#1621): a notice that waits for one before it, whose notifier hung, has its whole time left when its turn comes.
func TestANoticesTimeBeginsWithItsTurn(t *testing.T) {
	n := make(deadlineNotifier, 1)
	st := &Store{notifier: n, notified: &[]string{}}
	st.Report([]string{"the policy does not apply"})
	st.nmu.Lock()
	go st.Notify(t.Context())
	time.Sleep(50 * time.Millisecond) // it waits for its turn by then; one that does not yet passes too
	turn := time.Now()
	st.nmu.Unlock()
	if deadline := <-n; deadline.Before(turn.Add(notifyWait)) {
		t.Errorf("the notifier's deadline is %v after its turn, want %v", deadline.Sub(turn), notifyWait)
	}
}
