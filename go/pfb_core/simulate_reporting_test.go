package main

import (
	"encoding/json"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Issue #6135: SimulateTraffic omits DNS-only input fields for IP targets, exposes per-set effect,
// disambiguates `listed` params, exposes layer strengthName & overriddenBy, and includes TTL on records.

func TestSimulateTrafficAddressOmitsDNSInputFields(t *testing.T) {
	r := newSimulatorRig(t)
	methods := map[string]method{}
	r.lists.lister.wrap(methods)
	got, err := methods["SimulateTraffic"].call(t.Context(), []byte(`{"target":"192.0.2.9","client":"192.0.2.8"}`))
	if err != nil {
		t.Fatalf("SimulateTraffic: %v", err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Input map[string]any `json:"input"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Input["kind"] != "address" {
		t.Fatalf("kind = %v, want address", doc.Input["kind"])
	}
	for _, field := range []string{"qtype", "transport", "resolveUpstream"} {
		if _, present := doc.Input[field]; present {
			t.Errorf("input.%s must be omitted for address target, got %v", field, doc.Input[field])
		}
	}

	// Domain target with resolveUpstream: false must preserve the explicit false value in JSON.
	gotDomain, err := methods["SimulateTraffic"].call(t.Context(), []byte(`{"target":"free.example","resolveUpstream":false}`))
	if err != nil {
		t.Fatalf("SimulateTraffic domain: %v", err)
	}
	rawDomain, err := json.Marshal(gotDomain)
	if err != nil {
		t.Fatal(err)
	}
	var domainDoc struct {
		Input map[string]any `json:"input"`
	}
	if err := json.Unmarshal(rawDomain, &domainDoc); err != nil {
		t.Fatal(err)
	}
	if v, ok := domainDoc.Input["resolveUpstream"]; !ok || v != false {
		t.Errorf("domain input.resolveUpstream = (%v, %v), want (false, true)", v, ok)
	}
}

func TestSimulateTrafficListedParamsAndLayerOverrides(t *testing.T) {
	r := newSimulatorRig(t)
	// p.kids blocks kids.example via feed; Baseline permits kids.example (user whitelist = StrengthUser),
	// so Baseline overrides p.kids by strength.
	r.build([]string{"kids.example"}, nil, "typed.example")
	r.publish()

	reply := r.simulate(kidAsks("kids.example"))
	layersSeg := reply.segment(dns.SegmentLayers)
	if layersSeg.Code != "permit" {
		t.Fatalf("layers code = %q, want permit", layersSeg.Code)
	}
	var layers []decider.LayerTrace
	asJSON(t, layersSeg.Details, &layers)
	if len(layers) < 2 {
		t.Fatalf("got %d layers, want >= 2", len(layers))
	}
	if layers[0].StrengthName != "feed" {
		t.Errorf("layers[0].StrengthName = %q, want feed", layers[0].StrengthName)
	}
	if layers[0].OverriddenBy == nil || layers[0].OverriddenBy.Policy != "group-policy.dnsbl.baseline" || layers[0].OverriddenBy.Reason != "strength" {
		t.Errorf("layers[0].OverriddenBy = %+v, want baseline/strength", layers[0].OverriddenBy)
	}
	if layers[1].StrengthName != "user" {
		t.Errorf("layers[1].StrengthName = %q, want user", layers[1].StrengthName)
	}

	// Now test `listed` code: domain is listed in Baseline and permitted in Baseline (same layer, no policy-level permit action).
	r.build([]string{"blocked.example"}, nil, "typed.example")
	r.publish()
	listedReply := r.simulate(`{"target":"blocked.example"}`)
	listedSeg := listedReply.segment(dns.SegmentLayers)
	if listedSeg.Code != "listed" {
		t.Fatalf("listed code = %q, want listed", listedSeg.Code)
	}
	if listedSeg.Params["match"] != "blocked.example" {
		t.Errorf("listed params[match] = %q, want blocked.example", listedSeg.Params["match"])
	}
	if listedSeg.Params["permit"] == "" {
		t.Errorf("listed params[permit] is empty, want permitting entry")
	}
}

func TestSimulateTrafficResolutionIncludesTTLAndDuration(t *testing.T) {
	r := newSimulatorRig(t)
	reply := r.simulate(kidAsks("free.example"))
	resSeg := reply.segment(dns.SegmentResolution)
	var res dns.Resolution
	asJSON(t, resSeg.Details, &res)
	if len(res.Exchanges) == 0 || len(res.Exchanges[0].Records) == 0 {
		t.Fatalf("expected resolution exchange with records, got %+v", res)
	}
	if res.Exchanges[0].Records[0].TTL != 60 {
		t.Errorf("record TTL = %d, want 60", res.Exchanges[0].Records[0].TTL)
	}
	rawRes, err := json.Marshal(resSeg.Details)
	if err != nil {
		t.Fatal(err)
	}
	var resDoc struct {
		Exchanges []map[string]any `json:"exchanges"`
	}
	if err := json.Unmarshal(rawRes, &resDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := resDoc.Exchanges[0]["durationMs"]; !ok {
		t.Errorf("resolution.exchanges[0] missing durationMs key: %s", rawRes)
	}
}

func TestIPSegmentPopulatesPerSetEffect(t *testing.T) {
	addr := listedAddress{
		Address: "192.0.2.9",
		Sets: []listedSet{
			{SetEntry: update.SetEntry{Table: "pfB_DenyOut_v4", Class: "deny", Action: "deny", Direction: []string{"egress"}, State: update.SetHeld}},
			{SetEntry: update.SetEntry{Table: "pfB_DenyIn_v4", Class: "deny", Action: "deny", Direction: []string{"ingress"}, State: update.SetHeld}},
			{SetEntry: update.SetEntry{Table: "pfB_PermitOut_v4", Class: "permit", Action: "permit", Direction: []string{"egress"}, State: update.SetHeld}},
			{SetEntry: update.SetEntry{Table: "pfB_MatchOut_v4", Class: "match", Action: "match", Direction: []string{"egress"}, State: update.SetHeld}},
			{SetEntry: update.SetEntry{Table: "pfB_Alias_v4", Class: "alias", Action: "alias_only", Direction: []string{"egress"}, State: update.SetHeld}},
			{SetEntry: update.SetEntry{Table: "pfB_Unlocked_v4", Class: "deny", Action: "deny", Direction: []string{"egress"}, State: update.SetUnlocked}},
			{SetEntry: update.SetEntry{Table: "pfB_Unknown_v4", Class: "deny", Action: "deny", Direction: []string{"egress"}, State: update.SetUnknown}},
		},
	}
	_, judged := ipSegment([]listedAddress{addr}, true, "egress")
	want := []string{"blocks", "other_direction", "permits", "matches", "alias_only", "inactive", "unknown"}
	for i, w := range want {
		if got := judged[0].Sets[i].Effect; got != w {
			t.Errorf("set[%d] (%s) Effect = %q, want %q", i, judged[0].Sets[i].Table, got, w)
		}
	}
}
