package dns

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// issue #3848: pfB-DNS never fails to start. What the gateway can serve without, it serves without, and its applied
// status lists every part it serves without in `degraded`, in a fixed order, each part once.

// lostRow is one row of the status's degraded list.
type lostRow struct {
	Part   string `json:"part"`
	Reason string `json:"reason"`
}

// statusLost is the degraded list of srv's applied status, and the field as it is sent ("" when the status has none).
func statusLost(t *testing.T, srv *server) (rows []lostRow, raw string) {
	t.Helper()
	st, err := srv.view.status()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Degraded json.RawMessage `json:"degraded"`
	}
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatalf("status %s: %v", wire, err)
	}
	if got.Degraded == nil {
		return nil, ""
	}
	if err := json.Unmarshal(got.Degraded, &rows); err != nil {
		t.Fatalf("degraded %s: %v", got.Degraded, err)
	}
	return rows, string(got.Degraded)
}

func lostParts(rows []lostRow) []string {
	parts := []string{}
	for _, row := range rows {
		parts = append(parts, row.Part)
	}
	return parts
}

// requireLost fails unless the status lists exactly the parts in want, in that order, each reason holding the text with it.
func requireLost(t *testing.T, srv *server, when string, want map[string]string, order ...string) []lostRow {
	t.Helper()
	rows, _ := statusLost(t, srv)
	if got := lostParts(rows); !slices.Equal(got, append([]string{}, order...)) {
		t.Fatalf("%s: degraded parts %q, want %q; rows %+v", when, got, order, rows)
	}
	for _, row := range rows {
		if !strings.Contains(row.Reason, want[row.Part]) {
			t.Errorf("%s: reason of %s is %q, want it to hold %q", when, row.Part, row.Reason, want[row.Part])
		}
	}
	return rows
}

func echoOpen(decider.Options) (frontend, error) { return echoFrontend{}, nil }

// startHealthy starts the gateway of lifecycleConfig with set applied to it (nil: none). open nil boots the real decider.
func startHealthy(t *testing.T, open func(decider.Options) (frontend, error), set func(*config)) (*server, *capture) {
	t.Helper()
	cfg, logs := lifecycleConfig(t)
	cfg.open = open
	if set != nil {
		set(&cfg)
	}
	srv, err := startBound(cfg, logs.logf)
	if err != nil {
		t.Fatalf("start = %v, want the gateway to serve; log:\n%s", err, logs.text())
	}
	t.Cleanup(srv.shutdown)
	return srv, logs
}

// requirePlainDNS fails unless the gateway answers one plain UDP query: what it has lost is never its plain DNS.
func requirePlainDNS(t *testing.T, logs *capture) {
	t.Helper()
	query := buildQuery(t, 0x3848, "example.", true)
	to := listenAddr(t, firstLine(logs.text(), "listening udp+tcp "))
	if got, want := udpQuery(t, to, query), echoWithQR(seenQuery{wire: query})[0]; !bytes.Equal(got, want) {
		t.Fatalf("plain DNS answered %x, want %x", got, want)
	}
}

// A1: a DNS name or DDR flag that cannot be built is served without. The gateway starts, answers plain DNS, and the status
// says which part is gone; what still works (a valid name beside a bad --ddr-doh-443) keeps working.
func TestADNSNameOrDDRFlagThatCannotBeBuiltStartsTheGatewayWithoutIt(t *testing.T) {
	cases := []struct {
		name    string
		set     func(*config)
		dnsName string // the status's applied name
		order   []string
		reasons map[string]string
	}{
		{"an invalid --dns-name", func(c *config) { c.dnsName = "fw..lan" }, "", []string{"dns_name"}, map[string]string{"dns_name": `--dns-name "fw..lan"`}},
		{"an invalid --dns-name-answer", func(c *config) { c.dnsName, c.nameAnswers = "fw.example.lan", []string{"10.0.0.1=bad"} }, "", []string{"dns_name"}, map[string]string{"dns_name": "--dns-name-answer"}},
		{"--dns-name-answer without --dns-name", func(c *config) { c.nameAnswers = []string{"10.0.0.1=10.0.0.1"} }, "", []string{"dns_name"}, map[string]string{"dns_name": "--dns-name-answer needs --dns-name"}},
		{"--ddr without --dns-name", func(c *config) { c.ddr = true }, "", []string{"ddr"}, map[string]string{"ddr": "--ddr needs --dns-name"}},
		{"an invalid --ddr-doh-443", func(c *config) { c.dnsName, c.ddr, c.ddrDoH443 = "fw.example.lan", true, []string{"192.0.2.1:443"} }, "fw.example.lan", []string{"ddr"}, map[string]string{"ddr": `--ddr-doh-443 "192.0.2.1:443"`}},
		{"--ddr-doh-443 without --ddr", func(c *config) { c.dnsName, c.ddrDoH443 = "fw.example.lan", []string{"192.0.2.1"} }, "fw.example.lan", []string{"ddr"}, map[string]string{"ddr": "--ddr-doh-443 needs --ddr"}},
		{"an invalid --dns-name with --ddr", func(c *config) { c.dnsName, c.ddr = "fw..lan", true }, "", []string{"dns_name", "ddr"}, map[string]string{"dns_name": `--dns-name "fw..lan"`, "ddr": "--ddr needs"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, logs := startHealthy(t, echoOpen, c.set)
			requirePlainDNS(t, logs)
			status := statusObject(t, srv)
			if status["dns_name"] != c.dnsName || status["ddr"] != false || len(status["name_answers"].(map[string]any)) != 0 {
				t.Errorf("applied dns_name=%v ddr=%v name_answers=%v, want %q, no DDR and no name answers", status["dns_name"], status["ddr"], status["name_answers"], c.dnsName)
			}
			requireLost(t, srv, c.name, c.reasons, c.order...)
		})
	}
}

// A5 (#4986): a decider that cannot boot is never replaced by one that filters nothing: it is booted once, and its error is the start's.
func TestADeciderThatCannotBootIsNotReplacedByOneThatFiltersNothing(t *testing.T) {
	for _, noModule := range []bool{false, true} {
		cfg, logs := lifecycleConfig(t)
		cfg.noModule = noModule
		var boots []bool
		cfg.open = func(o decider.Options) (frontend, error) {
			if boots = append(boots, o.NoModule); len(boots) > 1 {
				return echoFrontend{}, nil
			}
			return nil, errors.New("the boot refused")
		}
		srv, err := startBound(cfg, logs.logf)
		if err == nil {
			srv.shutdown()
		}
		if err == nil || err.Error() != "decider: the boot refused" || !slices.Equal(boots, []bool{noModule}) {
			t.Errorf("no module %t: start = %v after the boots (no module) %v, want the first boot's error and no other boot", noModule, err, boots)
		}
	}
}

// B1: a certificate that cannot be loaded leaves the TLS listeners bound and every handshake failing: the status says so until
// a usable certificate is handed over.
func TestAnUnusableCertificateFileIsReportedUntilAUsableOneIsHanded(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absent.pem")
	srv, _ := startHealthy(t, echoOpen, func(c *config) {
		c.dotListen, c.dotPort, c.binder = []string{"127.0.0.1"}, freeport.Get(t), cfgBinder{pem: absent}
	})
	requireLost(t, srv, "no certificate loaded", map[string]string{"tls_certificate": absent}, "tls_certificate")
	listed := false
	for _, row := range statusObject(t, srv)["listeners"].([]any) {
		if r := row.(map[string]any); r["kind"] == "dot" && r["state"] == "listening" {
			listed = true
		}
	}
	if !listed {
		t.Errorf("the DoT listener is not listed as listening: %#v", statusObject(t, srv)["listeners"])
	}
	path, _ := goodPEM(t)
	pem, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	srv.certs.renew(pem)
	requireLost(t, srv, "after a usable certificate was handed", nil)
}

// S1: the list is always there, empty when nothing is lost; a consumer reads an absent field as an older gateway.
func TestAHealthyStartReportsAnEmptyDegradedList(t *testing.T) {
	path, _ := goodPEM(t)
	srv, _ := startHealthy(t, echoOpen, func(c *config) {
		c.dnsName, c.ddr, c.dotListen, c.dotPort, c.binder = "fw.example.lan", true, []string{"127.0.0.1"}, freeport.Get(t), cfgBinder{pem: path}
	})
	if rows, raw := statusLost(t, srv); raw != "[]" || len(rows) != 0 {
		t.Fatalf("degraded %q (%+v), want []", raw, rows)
	}
}
