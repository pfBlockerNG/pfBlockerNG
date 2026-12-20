package account

import (
	"slices"
	"testing"
)

// An account with root's user id, with root's group id alone, or with an id no account can have, is refused.
func TestOnlyAnUnprivilegedAccountHasACredential(t *testing.T) {
	for _, ids := range [][2]string{{"0", "0"}, {"0", "753"}, {"753", "0"}, {"2147483648", "753"}, {"753", "2147483648"}, {"-1", "753"}, {"753", ""}} {
		if cred, err := credential("x", ids[0], ids[1]); err == nil || cred != nil {
			t.Errorf("uid %q, gid %q: %v, %v; want a refusal", ids[0], ids[1], cred, err)
		}
	}
	cred, err := credential("x", "753", "754")
	if err != nil || cred.Uid != 753 || cred.Gid != 754 || cred.NoSetGroups || !slices.Equal(cred.Groups, []uint32{754}) {
		t.Errorf("uid 753, gid 754: %+v, %v; want these and the one group 754", cred, err)
	}
}
