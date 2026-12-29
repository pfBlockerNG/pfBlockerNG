package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Core's defaults are what today's PHP gives with nothing stored: the parity fixture's defaults case, field for field,
// and the fixture names every dns field the schema has.
func TestCoreDefaultsAreTheParityFixturesDefaults(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_dns_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			ID     string                     `json:"id"`
			Native map[string]json.RawMessage `json:"native"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(doc.Cases, func(c struct {
		ID     string                     `json:"id"`
		Native map[string]json.RawMessage `json:"native"`
	}) bool {
		return c.ID == "defaults"
	})
	if i < 0 {
		t.Fatal("the fixture has no defaults case")
	}
	want := doc.Cases[i].Native
	st := open(t, t.TempDir())
	if _, err := st.Initialize(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	value := projection(t, get(t, st, "dns"), "dns").Value
	if len(value) != len(want) {
		t.Errorf("the schema has %d dns fields, the fixture's defaults case %d: every field needs its PHP default", len(value), len(want))
	}
	for field, w := range want {
		if have := jsonOf(t, value[field]); have != string(w) {
			t.Errorf("default %s = %s, PHP gives %s", field, have, w)
		}
	}
}

// #5330: concurrent saves are written one after another, each over the last: none is refused for the one before it.
func TestConcurrentSavesAreEachWrittenOnce(t *testing.T) {
	st, _ := initialized(t)
	const n = 16
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			_, err := st.Save(t.Context(), changes(t, `{"dns": {"decisionCacheMax": `+jsonOf(t, 1000+i)+`}}`))
			results <- err
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Errorf("a concurrent save failed with %v, want it written", err)
		}
	}
	if snap := get(t, st); snap.Revision != n+1 {
		t.Errorf("after %d saves from revision 1 the store is at revision %d, want %d", n, snap.Revision, n+1)
	}
}

func writeStore(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, storeFile), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOpenRefusesAStoreWithDataAfterItsDocument(t *testing.T) {
	_, dir := initialized(t)
	raw, err := os.ReadFile(filepath.Join(dir, storeFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(writeStore(t, string(raw)+"garbage"), testSchema()); err == nil {
		t.Error("Open took a store with data after its JSON document")
	}
}

func TestOpenRefusesAStoreHoldingAProjectionThisCoreDoesNotKnow(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":4,"projections":{"dns":{"generation":2,"values":{}},
		"feedauth":{"generation":1,"values":{}},"retired":{"generation":1,"values":{}}}}`)
	if _, err := Open(dir, testSchema()); err == nil || !strings.Contains(err.Error(), "projection") {
		t.Errorf("Open = %v, want a refusal naming the unknown projection", err)
	}
}

// A Core whose schema grew reads the store an older Core wrote: a field or projection it does not hold is its default and
// the revision is unchanged. The generation that older store carries is ignored: a generation comes from the values.
func TestOpenFillsWhatAnOlderStoreDoesNotHoldWithDefaults(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":4,"projections":{"dns":{"generation":3,"values":{"control":true}}}}`)
	st, err := Open(dir, testSchema())
	if err != nil {
		t.Fatalf("Open of an older store: %v", err)
	}
	snap := get(t, st)
	dns, auth := projection(t, snap, "dns"), projection(t, snap, "feedauth")
	fresh := open(t, t.TempDir())
	if _, err := fresh.Initialize(t.Context(), changes(t, `{"dns": {"control": true}}`)); err != nil {
		t.Fatal(err)
	}
	want := get(t, fresh)
	if snap.Revision != 4 || dns.Value["control"] != true || dns.Value["replyLogging"] != true || auth.Value["user"] != "" ||
		dns.Generation != projection(t, want, "dns").Generation || auth.Generation != projection(t, want, "feedauth").Generation {
		t.Errorf("older store read as %s, want revision 4, control on and defaults, and the generations of equal values %s",
			jsonOf(t, snap), jsonOf(t, want))
	}
	if _, err := st.Save(t.Context(), changes(t, `{"feedauth": {"user": "u"}}`)); err != nil {
		t.Errorf("the grown store takes a save: %v", err)
	}
}

func TestAOneSidedBoundIsCheckedWithoutPanicking(t *testing.T) {
	floor := Field{Name: "n", Type: TypeInt, Default: int64(0), Min: new(int64(0))}
	ceiling := Field{Name: "n", Type: TypeInt, Default: int64(0), Max: new(int64(9))}
	if _, why := decode(floor, json.RawMessage(`-1`)); why == nil || !strings.Contains(why.Message, "0") {
		t.Errorf("below a lone minimum = %+v, want a reason naming 0", why)
	}
	if _, why := decode(ceiling, json.RawMessage(`10`)); why == nil || !strings.Contains(why.Message, "9") {
		t.Errorf("above a lone maximum = %+v, want a reason naming 9", why)
	}
}

// Once the new store is renamed into place it is the store: a failed directory sync after it still fails the call, but
// the next read serves what is on disk, never the revision before it.
func TestAFailedDirectorySyncAfterTheRenameServesWhatIsOnDisk(t *testing.T) {
	st, dir := initialized(t)
	syncDir = func(*os.File) error { return errors.New("injected directory sync failure") }
	t.Cleanup(func() { syncDir = (*os.File).Sync })
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"control": true}}`)); err == nil {
		t.Error("Save hid the failed directory sync")
	}
	mem := get(t, st)
	disk := get(t, open(t, dir))
	if jsonOf(t, mem) != jsonOf(t, disk) || mem.Revision != 2 {
		t.Errorf("memory %s, disk %s: want both at revision 2", jsonOf(t, mem), jsonOf(t, disk))
	}
}

// A standalone Core whose settings.json still holds a field the schema has dropped (logViaWebserver with #4054,
// hstsNullBlocking with #4056) starts without it and keeps the rest; its next save no longer stores it. The API still
// refuses the name (#4055).
func TestOpenDropsARetiredFieldAndKeepsTheRest(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":3,"projections":{"dns":{"values":`+
		`{"hstsNullBlocking":true,"logViaWebserver":false,"replyLogging":false}}}}`)
	st, err := Open(dir, Production())
	if err != nil {
		t.Fatalf("Open of a store holding retired fields: %v", err)
	}
	dns := projection(t, get(t, st), "dns")
	_, hsts := dns.Value["hstsNullBlocking"]
	_, webserver := dns.Value["logViaWebserver"]
	if hsts || webserver || dns.Value["replyLogging"] != false {
		t.Errorf("dns read as %s, want no retired field and replyLogging still off", jsonOf(t, dns))
	}
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"tldWildcard": true}}`)); err != nil {
		t.Fatalf("save after the load: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, storeFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hstsNullBlocking") || strings.Contains(string(raw), "logViaWebserver") {
		t.Errorf("the saved store still holds a retired field: %s", raw)
	}
	var invalid *ValidationError
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"hstsNullBlocking": false}}`)); !errors.As(err, &invalid) {
		t.Errorf("a save naming a retired field = %v, want a validation error", err)
	}
}

// A store initialized before #4054 also holds the read-only ingest projection's sinkholeV4 and sinkholeV6, which #4054
// dropped with the VIP response: it loads too (#4055).
func TestOpenDropsTheRetiredSinkholeAddresses(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":2,"projections":{"ingest":{"values":{"sinkholeV4":"","sinkholeV6":""}}}}`)
	st, err := Open(dir, Production())
	if err != nil {
		t.Fatalf("Open of a store holding the retired sinkhole addresses: %v", err)
	}
	ingest := projection(t, get(t, st), "ingest")
	_, v4 := ingest.Value["sinkholeV4"]
	_, v6 := ingest.Value["sinkholeV6"]
	if v4 || v6 {
		t.Errorf("ingest read as %s, want no sinkhole address", jsonOf(t, ingest))
	}
}

// A standalone store that saved the DNSBL mechanism "enabled" (the VIP response #4054 removed) loads it as Null Blocking
// (logging), "disabled_log", in a group too, as config.xml's migration and PfbConfig's read adapters take it; the API
// still refuses "enabled" (#4060).
func TestOpenReadsTheRemovedVipMechanismAsNullBlockingWithLogging(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":5,"projections":{"policy/dnsbl":{"values":{"logging":"enabled",`+
		`"groups":[{"name":"Ads","logging":"enabled"},{"name":"Mal","logging":"nodata"}]}}}}`)
	st, err := Open(dir, Production())
	if err != nil {
		t.Fatalf("Open of a store holding the VIP mechanism: %v", err)
	}
	policy := projection(t, get(t, st), "policy/dnsbl")
	want := `{"groups":[{"logging":"disabled_log","name":"Ads","primary":false,"top1mFilter":false},` +
		`{"logging":"nodata","name":"Mal","primary":false,"top1mFilter":false}],"logging":"disabled_log"}`
	got := map[string]any{"logging": policy.Value["logging"], "groups": policy.Value["groups"]}
	if jsonOf(t, got) != want {
		t.Errorf("policy/dnsbl read as %s, want %s", jsonOf(t, got), want)
	}
	var invalid *ValidationError
	if _, err := st.Save(t.Context(), changes(t, `{"policy/dnsbl": {"logging": "enabled"}}`)); !errors.As(err, &invalid) {
		t.Errorf("a save of the VIP mechanism = %v, want a validation error", err)
	}
}

// A store that holds the Blacklist mechanism, which the logging of each DNSBL group replaced (#6119), loads without it, whatever its value, and
// the API takes it from no one.
func TestOpenDropsTheRetiredBlacklistMechanism(t *testing.T) {
	for _, stored := range []string{"enabled", "nxdomain"} {
		dir := writeStore(t, `{"format":1,"revision":2,"projections":{"policy/dnsbl":{"values":{"blacklistLogging":"`+stored+`"}}}}`)
		st, err := Open(dir, Production())
		if err != nil {
			t.Fatalf("Open of a store holding the Blacklist mechanism %s: %v", stored, err)
		}
		if got, ok := projection(t, get(t, st), "policy/dnsbl").Value["blacklistLogging"]; ok {
			t.Errorf("blacklistLogging = %v, want no such field", got)
		}
		var invalid *ValidationError
		if err := st.Validate(changes(t, `{"policy/dnsbl": {"blacklistLogging": "`+stored+`"}}`)); !errors.As(err, &invalid) {
			t.Errorf("Validate of the Blacklist mechanism %s = %v, want a validation error", stored, err)
		}
	}
}

// A store that holds the Whitelist, the TLD Blacklist or the Regex List, which are Custom Sources since #6162, loads without them, and the API takes
// them from no one.
func TestOpenDropsTheRetiredDNSBLLists(t *testing.T) {
	for field, value := range map[string]string{"whitelist": `[{"domain":"a.example"}]`, "tldBlacklist": `[{"tld":"xyz"}]`, "regex": `true`, "regexList": `[{"pattern":"^a"}]`} {
		dir := writeStore(t, `{"format":1,"revision":2,"projections":{"policy/dnsbl":{"values":{"`+field+`":`+value+`,"top1m":true}}}}`)
		st, err := Open(dir, Production())
		if err != nil {
			t.Fatalf("Open of a store holding %s: %v", field, err)
		}
		dnsbl := projection(t, get(t, st), "policy/dnsbl").Value
		if _, ok := dnsbl[field]; ok || dnsbl["top1m"] != true {
			t.Errorf("policy/dnsbl read as %s, want no %s and the rest as it was", jsonOf(t, dnsbl), field)
		}
		var invalid *ValidationError
		if err := st.Validate(changes(t, `{"policy/dnsbl": {"`+field+`": `+value+`}}`)); !errors.As(err, &invalid) {
			t.Errorf("Validate of %s = %v, want a validation error", field, err)
		}
	}
}

// A store saved before #4273 holds ingest.dnsblLenient, which dnsblParseMode replaced: Open drops it instead of refusing the
// whole store (Core would not start, and every Update would fail). Ingest is read-only, so the dropped value was a default.
func TestOpenDropsTheRetiredDnsblLenient(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":2,"projections":{"ingest":{"values":{"dnsblLenient":true}}}}`)
	st, err := Open(dir, Production())
	if err != nil {
		t.Fatalf("Open of a store holding the retired dnsblLenient: %v", err)
	}
	ingest := projection(t, get(t, st), "ingest")
	if _, ok := ingest.Value["dnsblLenient"]; ok || ingest.Value["dnsblParseMode"] != "ports" {
		t.Errorf("ingest read as %s, want no dnsblLenient and the default dnsblParseMode ports", jsonOf(t, ingest))
	}
}

// Scenario (#5179): a field a client names is named back as it was given, also when it looks like a list's row and the load left a row of
// that list out.
func TestAnUnknownFieldIsNamedAsItWasGiven(t *testing.T) {
	for _, name := range []string{"groups[0]", "x[+1]", "y[007]"} {
		document := changes(t, `{"feeds/ipv4": {"groups": [{"name": "!!!"}, {"name": "a"}], "`+name+`": 1}}`)
		errs, _, _ := Check(Production(), document, nil)
		if len(errs) != 1 || errs[0].Field != "feeds/ipv4."+name || errs[0].Code != "unknown_field" {
			t.Errorf("%s: the load answers %v, want feeds/ipv4.%s unknown", name, errs, name)
		}
	}
}
