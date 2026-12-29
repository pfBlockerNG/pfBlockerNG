package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

func TestGetDNSStatusReportsReplyCacheOccupancyAndConfiguredCapacity(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	up, _ := plainUpstream(t)
	upHost, upPort, _ := net.SplitHostPort(up)
	h := startDNSCoreOff(t, dir, nil, map[string]any{
		"mode": "standalone", "cacheSize": 50, "cacheMaxTime": 3600,
	})
	port := freeport.Get(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{
		"system": map[string]any{"hostname": "fw", "domain": "home.arpa", "servers": []any{map[string]any{"address": upHost + ":" + upPort}}},
	})
	h.reconfigure()
	h.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()

	readCache := func() (entries, max int) {
		t.Helper()
		st := h.dnsStatus()
		raw, ok := st.Status["cache"]
		if !ok {
			t.Fatalf("GetDNSStatus status has no cache field: %v", st.Status)
		}
		var c struct {
			Entries int `json:"entries"`
			Max     int `json:"max"`
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal status.cache (%s): %v", raw, err)
		}
		return c.Entries, c.Max
	}

	if entries, max := readCache(); entries != 0 || max != 50 {
		t.Fatalf("before queries: cache = %d/%d, want 0/50", entries, max)
	}
	h.ask("alpha.example", dnsmessage.TypeA)
	h.ask("beta.example", dnsmessage.TypeA)
	if entries, max := readCache(); entries != 2 || max != 50 {
		t.Fatalf("after 2 queries: cache = %d/%d, want 2/50", entries, max)
	}
	wantJSON(t, h.post("ClearDNSCache", `{"requestId":"c-cache-row"}`), 200, `{"cleared":true}`)
	if entries, max := readCache(); entries != 0 || max != 50 {
		t.Fatalf("after ClearDNSCache: cache = %d/%d, want 0/50", entries, max)
	}
}
