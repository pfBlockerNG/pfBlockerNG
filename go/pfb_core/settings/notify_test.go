package settings

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeNotifier records each list of faults it is handed; err fails every call.
type fakeNotifier struct {
	calls [][]string
	err   error
}

func (n *fakeNotifier) Notify(_ context.Context, faults []string) error {
	n.calls = append(n.calls, faults)
	return n.err
}

func loadOnFake(t *testing.T, f *fakeAdapter, n Notifier) *Store {
	t.Helper()
	st, err := LoadOn(Platform{Settings: &AdapterBackend{Path: f.path}, Notifier: n}, Production())
	if err != nil {
		t.Fatalf("LoadOn: %v", err)
	}
	return st
}

// What a load leaves out reaches the user once: a load that leaves the same out tells no one again, and one that leaves
// nothing out withdraws it (owner, 2026-11-29: Core notifies the user; issue #3977).
func TestTheNotifierIsToldOfWhatALoadLeftOutOnceAndWhenItIsGone(t *testing.T) {
	f := newFakeAdapter(t, skipReply(t))
	n := &fakeNotifier{}
	st := loadOnFake(t, f, n)
	if len(n.calls) != 1 || len(n.calls[0]) != 3 {
		t.Fatalf("the notifier was handed %q, want one call with the three values left out", n.calls)
	}
	for _, want := range []string{`name "!!!"`, `name "a b"`, `header "DNSBL IP"`} {
		if !strings.Contains(strings.Join(n.calls[0], "\n"), want) {
			t.Errorf("the faults %q name no %s", n.calls[0], want)
		}
	}

	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(n.calls) != 1 {
		t.Errorf("a load that left out the same was told again: %q", n.calls)
	}

	f.reply(jsonOf(t, map[string]any{"version": 1, "revision": 9, "settings": map[string]any{}}))
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(n.calls) != 2 || len(n.calls[1]) != 0 {
		t.Errorf("a load that left nothing out did not withdraw the faults: %q", n.calls)
	}
}

// A notifier that fails keeps Core running, and the next load tells it again.
func TestAFailingNotifierKeepsCoreRunningAndIsToldAgain(t *testing.T) {
	f := newFakeAdapter(t, skipReply(t))
	n := &fakeNotifier{err: errors.New("down")}
	st := loadOnFake(t, f, n)
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(n.calls) != 2 {
		t.Errorf("a failed notification was not made again by the next load: %d calls", len(n.calls))
	}
}

// The pfSense driver asks the settings adapter to notify: the faults as a list, an empty one (never null) to close the notice;
// an adapter refusal is the call's error.
func TestThePfSenseDriverSendsTheFaultsToTheAdapterAndAnEmptyListToClose(t *testing.T) {
	f := newFakeAdapter(t, `{"version":1}`)
	n := &AdapterNotifier{Path: f.path}
	if err := n.Notify(t.Context(), []string{"a fault"}); err != nil {
		t.Fatal(err)
	}
	if got := f.request(); got != `{"version":1,"op":"notify","faults":["a fault"]}` {
		t.Errorf("the adapter was sent %s", got)
	}
	if err := n.Notify(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if got := f.request(); got != `{"version":1,"op":"notify","faults":[]}` {
		t.Errorf("the adapter was sent %s, want an empty list", got)
	}
	f.reply(`{"version":1,"error":{"code":"unavailable","message":"busy"}}`)
	if err := n.Notify(t.Context(), nil); err == nil {
		t.Error("a refused notification is no error")
	}
}
