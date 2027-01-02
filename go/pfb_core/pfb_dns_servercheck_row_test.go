package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Scenario (#4410): DNS General checks one custom server row as it is typed: CheckUpstreamServers given a row checks that row
// alone, not the saved servers. The row is untrusted input, checked as the page checks it: a transport of the five; for Normal its IP
// address (its hostname unused); for an encrypted one an IP address, a hostname (never an IP address; with Encrypted (Auto) or (DoH)
// optionally with DoH's port), or both. Anything else is refused. The page checks the hostname's form; Core refuses what it cannot
// forward to.
func TestTheCertificateCheckOfAGivenRowChecksThatRowAloneAndRefusesAMalformedOne(t *testing.T) {
	h := startDNSCoreOff(t, scratchDir(t), nil, map[string]any{"mode": "standalone", "servers": "custom", "customServers": "dot 192.0.2.9"})

	got := h.post("CheckUpstreamServers", `{"row":{"transport":"dot","host":"dns.example","address":"127.0.0.1"}}`)
	var body struct {
		Servers []struct {
			Server    string `json:"server"`
			Host      string `json:"host"`
			Addresses []struct {
				Address string `json:"address"`
			} `json:"addresses"`
		} `json:"servers"`
	}
	if got.status != http.StatusOK || json.Unmarshal(got.body, &body) != nil {
		t.Fatalf("a well-formed row: %d %s", got.status, got.body)
	}
	if len(body.Servers) != 1 || body.Servers[0].Server != "dot://127.0.0.1:853#dns.example" || body.Servers[0].Host != "dns.example" ||
		len(body.Servers[0].Addresses) != 1 || body.Servers[0].Addresses[0].Address != "127.0.0.1" {
		t.Errorf("the given row was checked as %s; want it alone, dot://127.0.0.1:853#dns.example", got.body)
	}

	got = h.post("CheckUpstreamServers", `{"row":{"transport":"normal","host":"","address":"127.0.0.1"}}`)
	if got.status != http.StatusOK || json.Unmarshal(got.body, &body) != nil || len(body.Servers) != 1 || body.Servers[0].Server != "udp://127.0.0.1:53" {
		t.Errorf("a Normal row: %d %s; want it checked as udp://127.0.0.1:53", got.status, got.body)
	}

	for _, c := range []struct{ row, field string }{
		{`{"transport":"normal","host":"dns.example","address":""}`, "row.address"},
		{`{"transport":"tls","host":"dns.example","address":""}`, "row.transport"},
		{`{"transport":"odoh","host":"dns.example"}`, "row.relay"},
		{`{"transport":"odoh","host":"dns.example","relay":"http://relay.example/proxy"}`, "row.relay"},
		{`{"transport":"odoh","host":"192.0.2.1","relay":"https://relay.example/proxy"}`, "row.host"},
		{`{"transport":"odoh","host":"dns.example:8443","relay":"https://relay.example/proxy"}`, "row.host"},
		{`{"transport":"dot","host":"","address":""}`, "row.host"},
		{`{"transport":"dot","host":"","address":"192.0.2.1:853"}`, "row.address"},
		{`{"transport":"dot","host":"","address":"fe80::1%em0"}`, "row.address"},
		{`{"transport":"dot","host":"9.9.9.9","address":""}`, "row.host"},
		{`{"transport":"dot","host":"dns.example:853","address":""}`, "row.host"},
		{`{"transport":"doh","host":"dns.example:0","address":""}`, "row.host"},
		{`{"transport":"doh","host":"https://dns.example/q","address":""}`, "row.host"},
		{`{"transport":"doh","host":"dns.example 192.0.2.1","address":""}`, "row.host"},
		{`{"transport":"doh","host":"2620:fe::fe","address":""}`, "row.host"},
	} {
		wantError(t, h.post("CheckUpstreamServers", `{"row":`+c.row+`}`), http.StatusBadRequest, "invalid_argument", c.field)
	}
}

// Scenario (#4410 review): a hostname with its trailing dot, which the page accepts, is checked, not refused: alone, and with DoH's
// port.
func TestTheCertificateCheckOfARowTakesAHostnameWithItsTrailingDot(t *testing.T) {
	h := startDNSCoreOff(t, scratchDir(t), nil, map[string]any{"mode": "standalone", "servers": "custom", "customServers": "dot 192.0.2.9"})
	for row, want := range map[string]string{
		`{"transport":"dot","host":"dns.quad9.net.","address":"127.0.0.1"}`:      "dot://127.0.0.1:853#dns.quad9.net",
		`{"transport":"doh","host":"dns.quad9.net.:8443","address":"127.0.0.1"}`: "doh://127.0.0.1:8443#dns.quad9.net",
	} {
		got := h.post("CheckUpstreamServers", `{"row":`+row+`}`)
		var body struct {
			Servers []struct {
				Server string `json:"server"`
			} `json:"servers"`
		}
		if got.status != http.StatusOK || json.Unmarshal(got.body, &body) != nil || len(body.Servers) != 1 || body.Servers[0].Server != want {
			t.Errorf("%s: %d %s; want it checked as %s", row, got.status, got.body, want)
		}
	}
}
