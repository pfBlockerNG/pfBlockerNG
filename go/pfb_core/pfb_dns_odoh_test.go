package main

import (
	"encoding/json"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

func TestODoHCustomRowsKeepExplicitAlternatives(t *testing.T) {
	f := factsOf(t, lanFacts)
	in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{
		"interfaces": "lan", "mode": "standalone", "servers": "custom",
		"customServers": "odoh dns.example https://relay.example/proxy\nodoh dns.example http://relay.example/proxy\nnormal 192.0.2.7",
	}), pfbDNS: true, enabled: true}
	cfg, _ := dnsConfigOf(in, f)
	servers := cfg.Forward.Servers
	if cfg.Forward.Unbound || len(servers) != 2 || servers[0].Transport != forward.ODoH ||
		servers[0].Host != "dns.example" || servers[0].RelayURL != "https://relay.example/proxy" || servers[1].Transport != forward.UDP {
		t.Errorf("forwarding %+v, want the valid ODoH pair and the explicit plain alternative", cfg.Forward)
	}
}

func TestODoHSystemServersDoNotInventAPublicQueryFallback(t *testing.T) {
	f := factsOf(t, lanFacts)
	if err := json.Unmarshal([]byte(`{"servers":[{"host":"dns.example","relay":"https://relay.example/proxy"}]}`), &f.System); err != nil {
		t.Fatal(err)
	}
	f.System.AllowOverride = true // a learned address carries no relay
	for _, mode := range []string{"standalone", "unbound"} {
		in := dnsInputs{pfbdns: pfbdnsValues(map[string]any{
			"interfaces": "lan", "mode": mode, "transport": "odoh",
		}), pfbDNS: true, enabled: true}
		cfg, _ := dnsConfigOf(in, f)
		servers := cfg.Forward.Servers
		if mode == "unbound" {
			servers = cfg.Forward.Fallback
		}
		if len(servers) != 1 || servers[0].Transport != forward.ODoH ||
			servers[0].Host != "dns.example" || servers[0].RelayURL != "https://relay.example/proxy" {
			t.Errorf("%s: forwarding %+v, want only the configured ODoH pair", mode, cfg.Forward)
		}
	}
}
