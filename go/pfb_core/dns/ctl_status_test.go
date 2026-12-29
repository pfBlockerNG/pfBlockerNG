package dns

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// statusConfig is a gateway config with DoT served on a good certificate.
func statusConfig(t *testing.T) (config, *capture) {
	t.Helper()
	cfg, logs := lifecycleConfig(t)
	path, _ := goodPEM(t)
	cfg.dotListen, cfg.dotPort, cfg.binder = cfg.listen, freeport.Get(t), cfgBinder{pem: path}
	return cfg, logs
}

// viewObject is the applied status v reads, as the JSON object GetDNSStatus carries.
func viewObject(t *testing.T, v *statusView) map[string]any {
	t.Helper()
	st, err := v.status()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// statusObject is the applied status of the serving srv.
func statusObject(t *testing.T, srv *server) map[string]any {
	t.Helper()
	return viewObject(t, srv.view)
}

// newStatusView is the status of a gateway with no TLS transport and an echoing decider; set fills in what it serves.
func newStatusView(t *testing.T, set func(*statusView)) (*statusView, *rig) {
	t.Helper()
	r := newRig(t, rigConfig{acl: aclMixed})
	v := &statusView{listeners: &listenerSet{}, frontend: echoFrontend{}, g: r.g}
	set(v)
	return v, r
}

func TestStatusWireReportsAppliedLongConfiguration(t *testing.T) {
	cfg, logs := statusConfig(t)
	cfg.dnsName, cfg.ddr = "DNS.example.", true
	cfg.nameAnswers = []string{"127.0.0.1=192.0.2.1,2001:db8::1", "::1=", "192.0.2.2=192.0.2.3", "2001:db8::2=2001:db8::3"}
	for i := 1; i <= 100; i++ {
		cfg.nameAnswers = append(cfg.nameAnswers, fmt.Sprintf("198.51.100.%d=192.0.2.1", i))
	}
	if len(strings.Join(cfg.nameAnswers, " --dns-name-answer ")) <= 2048 {
		t.Fatal("fixture must exceed ps limit")
	}
	srv, err := startBound(cfg, logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.shutdown()
	got := statusObject(t, srv)
	if got["version"] != float64(1) || got["pid"] != float64(os.Getpid()) || got["ready"] != true || got["upstream"] != netip.MustParseAddrPort(cfg.upstream).String() || got["dns_name"] != "dns.example" || got["ddr"] != true {
		t.Fatalf("runtime/applied fields: %#v", got)
	}
	names := got["name_answers"].(map[string]any)
	for local, want := range map[string]string{"127.0.0.1": `{"a":["192.0.2.1"],"aaaa":["2001:db8::1"]}`, "::1": `{"a":[],"aaaa":[]}`, "192.0.2.2": `{"a":["192.0.2.3"],"aaaa":[]}`, "2001:db8::2": `{"a":[],"aaaa":["2001:db8::3"]}`} {
		var expected any
		_ = json.Unmarshal([]byte(want), &expected)
		if !reflect.DeepEqual(names[local], expected) {
			t.Fatalf("name answer %s: %#v want %s", local, names[local], want)
		}
	}
	if len(names) != 104 || names["203.0.113.1"] != nil {
		t.Fatalf("owned/unowned names: %#v", names)
	}
	if len(got["listeners"].([]any)) != 2 {
		t.Fatalf("listener inventory: %#v", got["listeners"])
	}
	ads := got["advertisements"].(map[string]any)
	if len(ads) != 104 {
		t.Fatalf("advertisement locals %d want 104", len(ads))
	}
	ad := ads["127.0.0.1"].(map[string]any)
	recs := ad["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("DoT designation: %#v", ad)
	}
	rec := recs[0].(map[string]any)
	if rec["alpn"] != "dot" || rec["target"] != "DNS.example" || rec["hint"] != "127.0.0.1" || rec["priority"] != float64(2) || rec["port"] != float64(cfg.dotPort) || rec["path"] != "" {
		t.Fatalf("DoT record: %#v", rec)
	}
}

func TestStatusWireEmptyRefusedAndBounded(t *testing.T) {
	v, r := newStatusView(t, func(c *statusView) {
		c.listeners = &listenerSet{cfg: config{upstream: "[::1]:5353"}, served: map[string]func(){"udp+tcp 0.0.0.0:53": nil}, refused: map[string]string{"dot [::1]:853": "bind refused"}}
	})
	r.g.cancel()
	got := viewObject(t, v)
	if got["ready"] != false || got["dns_name"] != "" || got["ddr"] != false || got["upstream"] != "[::1]:5353" {
		t.Fatalf("uninitialized fields: %#v", got)
	}
	if !reflect.DeepEqual(got["name_answers"], map[string]any{}) {
		t.Fatalf("empty names: %#v", got)
	}
	rows := got["listeners"].([]any)
	if len(rows) != 2 || rows[0].(map[string]any)["state"] != "refused" || rows[0].(map[string]any)["reason"] != "bind refused" || rows[1].(map[string]any)["reason"] != "" {
		t.Fatalf("sorted refusal/listening: %#v", rows)
	}
	for _, v := range got["advertisements"].(map[string]any) {
		a := v.(map[string]any)
		if !reflect.DeepEqual(a["records"], []any{}) || !reflect.DeepEqual(a["additional"], []any{}) {
			t.Fatalf("empty ad: %#v", a)
		}
	}
}
