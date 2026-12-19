package update

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// Only a 401 or a 403 to a feed that uses a credential set names the set to check.
func TestOnlyARefusedAccessNamesTheCredentialSet(t *testing.T) {
	named := "; the server refused access: check the credential set s"
	for _, c := range []struct{ credential, reason, want string }{
		{"s", "401 Unauthorized", named}, {"s", "403 Forbidden", named}, {"s", "404 Not Found", ""}, {"", "401 Unauthorized", ""},
	} {
		if got := refusedAccess(feedstage.Feed{Credential: c.credential}, c.reason); got != c.want {
			t.Errorf("refusedAccess(%q, %q) = %q, want %q", c.credential, c.reason, got, c.want)
		}
	}
}

// A set that does not exist is named as such, a field without a value by its name.
func TestAStoppedFeedsMessageNamesWhatToFillIn(t *testing.T) {
	for want, missing := range map[string][]string{
		"the feed is not run: the credential set s does not exist":               {},
		"the feed is not run: the credential set s has no usable value for a, b": {"a", "b"},
		"the feed is not run this Update":                                        nil,
	} {
		if got := stoppedMessage(worklist.Item{Stopped: "credential_missing", Feed: feedstage.Feed{Credential: "s", Missing: missing}}); got != want {
			t.Errorf("message = %q, want %q", got, want)
		}
	}
	other := worklist.Item{Stopped: "feed_folder_unrecoverable", Feed: feedstage.Feed{Credential: "s", Missing: []string{"a"}}}
	if got := stoppedMessage(other); got != "the feed is not run this Update" {
		t.Errorf("message of another stop = %q, want it to leave the set out", got)
	}
}
