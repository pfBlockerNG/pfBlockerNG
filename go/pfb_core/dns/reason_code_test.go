package dns

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// codedRow is one row of the status's degraded list with the code of its reason (issue #6462).
type codedRow struct {
	Part         string            `json:"part"`
	Reason       string            `json:"reason"`
	ReasonCode   string            `json:"reasonCode"`
	ReasonParams map[string]string `json:"reasonParams"`
}

func codedRows(t *testing.T, srv *server) map[string]codedRow {
	t.Helper()
	_, raw := statusLost(t, srv)
	var rows []codedRow
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		t.Fatalf("degraded %s: %v", raw, err)
	}
	by := map[string]codedRow{}
	for _, row := range rows {
		by[row.Part] = row
	}
	return by
}

// A flag that does not go with another is a client's mistake and has no code; a certificate that does not load has one.
func TestTheStatusOfAnUnusableCertificateHasACode(t *testing.T) {
	absent := t.TempDir() + "/absent.pem"
	srv, _ := startHealthy(t, echoOpen, func(c *config) {
		c.dnsName, c.dotListen, c.binder = "fw..lan", []string{"127.0.0.1"}, cfgBinder{pem: absent}
	})
	rows := codedRows(t, srv)
	got := rows["tls_certificate"]
	if detail := got.ReasonParams["detail"]; got.ReasonCode != "tls_certificate_unusable" || !strings.Contains(detail, absent) || !strings.Contains(got.Reason, detail) {
		t.Errorf("tls_certificate is %+v, want the code tls_certificate_unusable, and as its detail why the file is not read", got)
	}
	if name := rows["dns_name"]; name.Reason == "" || name.ReasonCode != "" || name.ReasonParams != nil {
		t.Errorf("dns_name is %+v, want a reason without a code", name)
	}
}

// A value of a code keeps the rules of a reason: a consumer rejects the whole status for one bad text.
func TestTheValuesOfACodeAreCleanedLikeTheReason(t *testing.T) {
	var lost decider.DegradedPart
	if err := json.Unmarshal([]byte(`{"Part": "dnsbl", "Reason": "why", "reasonCode": "some_code", "reasonParams": {"detail": "bad\nvalue", "previous": "`+
		strings.Repeat("x", 400)+`"}}`), &lost); err != nil {
		t.Fatal(err)
	}
	srv, _ := startHealthy(t, func(decider.Options) (frontend, error) { return lossyFrontend{lost: []decider.DegradedPart{lost}}, nil }, nil)
	got := codedRows(t, srv)["dnsbl"]
	if got.ReasonCode != "some_code" || got.ReasonParams["detail"] != "badvalue" || got.ReasonParams["previous"] != strings.Repeat("x", 300) {
		t.Errorf("dnsbl is %+v, want the code, one line, and 300 bytes at most", got)
	}
}
