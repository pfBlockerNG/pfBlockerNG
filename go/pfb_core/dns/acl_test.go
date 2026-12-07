package dns

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

type capturedLog struct {
	mu    sync.Mutex
	lines []string
}

func (c *capturedLog) logf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}

func (c *capturedLog) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.lines)
}

func (c *capturedLog) joined() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "\n")
}

// aclRows is the loaded acls section of conf, `access-control: <netblock> <action>` lines in Unbound's words as the rigs write
// them (# comments allowed), mapped as the Outpost maps them: only deny and refuse act. Core links no walker, not even in its tests.
func aclRows(t *testing.T, conf string) platform.ACLs {
	t.Helper()
	s := platform.ACLs{Section: platform.Section{State: platform.Loaded}}
	for line := range strings.Lines(conf) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || f[0] != "access-control:" {
			t.Fatalf("aclRows: %q is no access-control row", line)
		}
		action := platform.Allow
		if f[2] == "deny" || f[2] == "refuse" {
			action = platform.ACLAction(f[2])
		}
		s.Rows = append(s.Rows, platform.ACLRow{Netblock: netip.MustParsePrefix(f[1]), Action: action})
	}
	return s
}

func checkLookup(t *testing.T, a *ACL, client string, want ACLAction) {
	t.Helper()
	if got := a.Lookup(netip.MustParseAddr(client)); got != want {
		t.Errorf("Lookup(%s): got %v, want %v", client, got, want)
	}
}

// Scenario (#4448): the platform's acls section decides who pfB-DNS answers. Loaded, its rows act and a client no row names is
// refused, even with no rows at all; Unbound's localhost allows sit beneath the rows, and an equal or more specific row overrides
// them. Absent (a platform with no client ACL), every client is allowed. Failed, the rows set last stay.
func TestTheACLAnswersByThePlatformsSection(t *testing.T) {
	loaded := func(rows ...string) platform.ACLs {
		s := platform.ACLs{Section: platform.Section{State: platform.Loaded}}
		for _, r := range rows {
			net, action, _ := strings.Cut(r, " ")
			s.Rows = append(s.Rows, platform.ACLRow{Netblock: netip.MustParsePrefix(net), Action: platform.ACLAction(action)})
		}
		return s
	}
	var a ACL
	a.Set(loaded())
	checkLookup(t, &a, "192.0.2.1", ACLRefuse)
	checkLookup(t, &a, "2001:db8::1", ACLRefuse)
	checkLookup(t, &a, "127.0.0.1", ACLForward)
	checkLookup(t, &a, "::1", ACLForward)

	a.Set(loaded("192.0.2.0/24 allow", "192.0.2.7/32 deny", "2001:db8::/32 refuse", "2001:db8:1::/48 allow", "127.0.0.2/32 deny", "::1/128 refuse",
		"203.0.113.7/24 deny")) // host bits: a hand-written dns_platform.json may carry them
	checkLookup(t, &a, "192.0.2.1", ACLForward)
	checkLookup(t, &a, "192.0.2.7", ACLDrop)
	checkLookup(t, &a, "::ffff:192.0.2.7", ACLDrop)
	checkLookup(t, &a, "198.51.100.1", ACLRefuse)
	checkLookup(t, &a, "2001:db8::1", ACLRefuse)
	checkLookup(t, &a, "2001:db8:1::1", ACLForward)
	checkLookup(t, &a, "127.0.0.1", ACLForward)
	checkLookup(t, &a, "127.0.0.2", ACLDrop)
	checkLookup(t, &a, "::1", ACLRefuse)
	checkLookup(t, &a, "203.0.113.9", ACLDrop)

	a.Set(platform.ACLs{Section: platform.Fail(fmt.Errorf("the Resolver's access control cannot be read"))})
	checkLookup(t, &a, "192.0.2.7", ACLDrop) // the last good rows stay
	checkLookup(t, &a, "198.51.100.1", ACLRefuse)

	a.Set(platform.ACLs{Section: platform.Section{State: platform.Absent}})
	for _, client := range []string{"192.0.2.7", "198.51.100.1", "2001:db8::1", "::1"} {
		checkLookup(t, &a, client, ACLForward)
	}
}
