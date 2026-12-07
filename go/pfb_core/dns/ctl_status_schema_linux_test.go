package dns

import (
	"testing"
)

func TestStatusWireUsesEffectiveStandardPorts(t *testing.T) {
	v, _ := newStatusView(t, func(c *statusView) {
		c.listeners = &listenerSet{cfg: config{upstream: "127.0.0.1:5353"}, served: map[string]func(){"udp+tcp 192.0.2.1:53": nil}}
		c.ddr = mustDDR(t, ddrTarget, ddrLoaded(t), ddrAt("192.0.2.1", 853), ddrAt("192.0.2.1", 4443), ddrAt("192.0.2.1", 853))
		c.ddr.setDoH443(addrSet("192.0.2.1"))
	})
	ads := viewObject(t, v)["advertisements"].(map[string]any)
	records := ads["192.0.2.1"].(map[string]any)["records"].([]any)
	if len(records) != 3 {
		t.Fatalf("records %#v want three transports", records)
	}
	for _, value := range records {
		r := value.(map[string]any)
		want := float64(853)
		if r["alpn"] == "h2" {
			want = 443
		}
		if r["port"] != want {
			t.Fatalf("effective port for %s: %v want %v", r["alpn"], r["port"], want)
		}
	}
}

func TestStatusWireReadinessFollowsCancellation(t *testing.T) {
	v, r := newStatusView(t, func(c *statusView) {
		c.listeners = &listenerSet{cfg: config{upstream: "127.0.0.1:5353"}}
	})
	if got := viewObject(t, v)["ready"]; got != true {
		t.Fatalf("initialized ready %v want true", got)
	}
	r.g.cancel()
	if got := viewObject(t, v)["ready"]; got != false {
		t.Fatalf("stopping ready %v want false", got)
	}
}
