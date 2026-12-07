// While a reconfigure's lease read is pending, pfB-DNS serves no lease read from Kea's old paths (#4419).
package main

import (
	"path/filepath"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#4419): Given printer read from Kea's socket, When the platform's data names a new IPv4 socket that does not answer
// yet, Then while that read is pending the reconfigure serves no lease read from the old socket: the upstream answers printer.
func TestAReconfigureServesNoLeasesReadFromAnOldKeaPath(t *testing.T) {
	dir := t.TempDir()
	var fail atomic.Bool
	c := leasesHost(t, map[string]any{"socket4": kea(t, filepath.Join(dir, "kea4.sock"), keaLease("printer", "192.168.1.50"), keaBusy, &fail)})
	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.168.1.50")

	c.setKea(map[string]any{"socket4": silentSocket(t, filepath.Join(dir, "kea4-new.sock"))})
	c.reconfigure() // its lease read waits on the new socket: what the gateway serves now is what the reconfigure gave it

	c.wantAddr("printer.home.arpa", dnsmessage.TypeA, "192.0.2.99")
}
