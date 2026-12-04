package main

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4410): in Encrypted a custom DoH URL is a server asked over every encrypted transport: DoH at the URL's host, port
// and path, DoQ and DoT at the same host on their own port.
func TestACustomDoHURLIsAnEncryptedServerWithItsDoHPort(t *testing.T) {
	s, ok := customServer(forward.Encrypted, "https://dns.example:8443/q")
	if !ok || s.Transport != forward.Encrypted || s.Host != "dns.example" || s.Path != "/q" || s.DoHPort != 8443 || s.Addr.Port() != 0 {
		t.Errorf("%+v %t: want an Encrypted server for dns.example, DoH on 8443 at /q, the other transports on their own port", s, ok)
	}
}
