package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4410): the save-time certificate check covers the servers the user gave, in Encrypted only: Standalone's servers
// (System or Custom), or in Unbound mode the System servers of the fallback chain, not the built-in public resolvers.
func TestTheCertificateCheckCoversTheServersTheUserGaveInEncryptedOnly(t *testing.T) {
	f := factsOf(t, lanFacts)
	names := func(list []forward.Server) []string {
		out := []string{}
		for _, s := range list {
			out = append(out, s.String())
		}
		return out
	}
	for _, c := range []struct {
		over map[string]any
		want []string
	}{
		{map[string]any{"transport": "normal"}, []string{}},
		{map[string]any{"transport": "encrypted"}, []string{"encrypted://192.0.2.53#dns.example"}},
		{map[string]any{"transport": "encrypted", "mode": "standalone", "servers": "custom", "customServers": "9.9.9.9\nhttps://dns.example/q"},
			[]string{"encrypted://9.9.9.9", "encrypted://dns.example"}},
	} {
		servers, _ := f.certCheckServers(pfbSettings(pfbdnsValues(c.over)), nil)
		if got := names(servers); !slices.Equal(got, c.want) {
			t.Errorf("%v: checked %v, want %v", c.over, got, c.want)
		}
	}
}
