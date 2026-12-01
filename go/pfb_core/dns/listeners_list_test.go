package dns

import (
	"errors"
	"testing"
)

// A refusal is recorded with the bind's own error, and an error that does not wrap one is recorded whole: a bind error
// of another shape must never take the start down.
func TestARefusalKeepsTheBindsOwnErrorAndAnUnwrappedErrorWhole(t *testing.T) {
	refused := map[string]string{}
	refuse(refused, "dot", "127.0.0.1", 853, listenError("127.0.0.1:853", errors.New("bind: address already in use")))
	refuse(refused, "doq", "::1", 853, errors.New("quic: no listener"))
	refuse(refused, "doh", "nonsense", 443, errors.New("not an address")) // no canonical key: not recorded
	want := map[string]string{"dot 127.0.0.1:853": "bind: address already in use", "doq [::1]:853": "quic: no listener"}
	if len(refused) != len(want) || refused["dot 127.0.0.1:853"] != want["dot 127.0.0.1:853"] || refused["doq [::1]:853"] != want["doq [::1]:853"] {
		t.Fatalf("refusals %q, want %q", refused, want)
	}
}
