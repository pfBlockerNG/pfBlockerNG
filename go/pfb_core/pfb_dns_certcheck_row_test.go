package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Scenario (#4410): DNS General checks one custom server row as it is typed: CheckUpstreamCertificates given a row checks that row
// alone, not the saved servers. The row is untrusted input, checked as the page checks it: an encrypted transport of the five, an IP
// address, a hostname (never an IP address; with Encrypted (Auto) or (DoH) optionally with DoH's port), or both. Anything else is
// refused.
func TestTheCertificateCheckOfAGivenRowChecksThatRowAloneAndRefusesAMalformedOne(t *testing.T) {
	h := startDNSCoreOff(t, scratchDir(t), nil, map[string]any{"mode": "standalone", "servers": "custom", "customServers": "dot 192.0.2.9"})

	got := h.post("CheckUpstreamCertificates", `{"row":{"transport":"dot","host":"dns.example","address":"127.0.0.1"}}`)
	var body struct {
		Servers []struct {
			Server    string   `json:"server"`
			Host      string   `json:"host"`
			Addresses []string `json:"addresses"`
		} `json:"servers"`
	}
	if got.status != http.StatusOK || json.Unmarshal(got.body, &body) != nil {
		t.Fatalf("a well-formed row: %d %s", got.status, got.body)
	}
	if len(body.Servers) != 1 || body.Servers[0].Server != "dot://127.0.0.1:853#dns.example" || body.Servers[0].Host != "dns.example" ||
		len(body.Servers[0].Addresses) != 1 || body.Servers[0].Addresses[0] != "127.0.0.1" {
		t.Errorf("the given row was checked as %s; want it alone, dot://127.0.0.1:853#dns.example", got.body)
	}

	for _, c := range []struct{ row, field string }{
		{`{"transport":"normal","host":"","address":"192.0.2.1"}`, "row.transport"},
		{`{"transport":"tls","host":"dns.example","address":""}`, "row.transport"},
		{`{"transport":"dot","host":"","address":""}`, "row.host"},
		{`{"transport":"dot","host":"","address":"192.0.2.1:853"}`, "row.address"},
		{`{"transport":"dot","host":"","address":"fe80::1%em0"}`, "row.address"},
		{`{"transport":"dot","host":"9.9.9.9","address":""}`, "row.host"},
		{`{"transport":"dot","host":"dns.example:853","address":""}`, "row.host"},
		{`{"transport":"doh","host":"dns.example:0","address":""}`, "row.host"},
		{`{"transport":"doh","host":"https://dns.example/q","address":""}`, "row.host"},
		{`{"transport":"doh","host":"dns.example 192.0.2.1","address":""}`, "row.host"},
		{`{"transport":"dot","host":"localhost","address":""}`, "row.host"},
	} {
		wantError(t, h.post("CheckUpstreamCertificates", `{"row":`+c.row+`}`), http.StatusBadRequest, "invalid_argument", c.field)
	}
}
