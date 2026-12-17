package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Every row of tests/core/fixtures/apply_contract_v2.json gives, from this Outpost, the verdict CoreUpdateV2ContractTest pins for
// pfb_core_update_v2_request() and pfb_core_update_v2_result() (issue #4795).
const contractFixture = "../../tests/core/fixtures/apply_contract_v2.json"

type contractRow struct {
	ID             string          `json:"id"`
	Request        json.RawMessage `json:"request"`
	Stdin          json.RawMessage `json:"stdin"`
	Accepted       json.RawMessage `json:"accepted"`
	AcceptedCounts map[string]int  `json:"acceptedCounts"`
	Refused        *string         `json:"refused"`
	Report         json.RawMessage `json:"report"`
	ReportJSON     json.RawMessage `json:"reportJSON"`
	Line           json.RawMessage `json:"line"`
}

func readContract(t *testing.T) (requests, results []contractRow) {
	t.Helper()
	raw, err := os.ReadFile(contractFixture)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Contract string        `json:"contract"`
		Requests []contractRow `json:"requests"`
		Results  []contractRow `json:"results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Contract != "update-command-version-2" {
		t.Fatalf("not the version 2 contract: %q, %v", doc.Contract, err)
	}
	return doc.Requests, doc.Results
}

// joined is the fixture's bytes: a JSON string, or a list of strings and {repeat, times} parts, each '{i}' the repetition's index.
func joined(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []byte(s)
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		t.Fatalf("not bytes: %.300s", raw)
	}
	var b bytes.Buffer
	for _, p := range parts {
		if json.Unmarshal(p, &s) == nil {
			b.WriteString(s)
			continue
		}
		var r struct {
			Repeat string `json:"repeat"`
			Times  int    `json:"times"`
		}
		if err := json.Unmarshal(p, &r); err != nil {
			t.Fatalf("not a part: %.300s", p)
		}
		for i := range r.Times {
			b.WriteString(strings.ReplaceAll(r.Repeat, "{i}", strconv.Itoa(i)))
		}
	}
	return b.Bytes()
}

func decodeAny(t *testing.T, raw []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// WHEN the Outpost reads each request row THEN it accepts it in the row's normal form, or refuses it for the row's reason, word
// for word, and reads nothing of it.
func TestTheOutpostReadsEveryRequestAsTheApplyDoes(t *testing.T) {
	rows, _ := readContract(t)
	if len(rows) < 190 {
		t.Fatalf("%d request rows", len(rows))
	}
	for _, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			var stdin []byte
			if row.Request == nil {
				stdin = joined(t, row.Stdin)
			} else {
				var b bytes.Buffer
				if err := json.Compact(&b, row.Request); err != nil {
					t.Fatal(err)
				}
				stdin = b.Bytes()
			}
			got, err := decodeRequest(stdin)
			if row.Refused != nil {
				if err == nil || err.Error() != *row.Refused {
					t.Fatalf("refused for %v, the apply refuses it for %q", err, *row.Refused)
				}
				if !reflect.DeepEqual(got, accepted{}) {
					t.Errorf("refused, yet read as %+v: a refused request is read as nothing", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused for %q, the apply accepts it", err)
			}
			if row.AcceptedCounts != nil {
				lists := map[string]int{"resources": len(got.Resources), "removed": len(got.Removed), "issues": len(got.Issues)}
				for list, n := range row.AcceptedCounts {
					if lists[list] != n {
						t.Errorf("%s: %d entries read, the apply reads %d", list, lists[list], n)
					}
				}
				aliases := map[string]bool{}
				for _, r := range got.Resources {
					if r.Alias == "" || aliases[r.Alias] {
						t.Errorf("%s has the alias %q: every resource has an alias of its own", r.ID, r.Alias)
					}
					aliases[r.Alias] = true
				}
				return
			}
			written, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if want := decodeAny(t, row.Accepted); !reflect.DeepEqual(decodeAny(t, written), want) {
				t.Errorf("read as %.600s\nthe apply reads %.600s", written, row.Accepted)
			}
		})
	}
}

// The refused report rows a report cannot hold: the apply refuses a field of the wrong type or name, which Go's types rule out.
var reportsNotHeld = []string{"unknown-field", "unknown-field-camel", "applied-list", "applied-number-generation", "changed-alias-number",
	"ip-changed-string", "reload-null", "failed-no-message", "failed-unknown-field", "failed-not-object"}

// WHEN the Outpost writes each report row THEN it writes the row's line byte for byte, or refuses the report for the row's reason,
// word for word, or the report is one a report cannot hold.
func TestTheOutpostWritesEveryResultLineAsTheApplyDoes(t *testing.T) {
	_, rows := readContract(t)
	var notHeld []string
	for _, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			raw := []byte(row.Report)
			if row.Report == nil {
				raw = joined(t, row.ReportJSON)
			}
			r, ok := asReport(raw)
			if !ok {
				notHeld = append(notHeld, row.ID)
				if row.Refused == nil {
					t.Fatalf("a report cannot hold it, the apply writes it")
				}
				return
			}
			line, err := writeResult(r)
			if row.Refused != nil {
				if err == nil || err.Error() != *row.Refused {
					t.Fatalf("refused for %v, the apply refuses it for %q", err, *row.Refused)
				}
				return
			}
			if want := joined(t, row.Line); err != nil || !bytes.Equal(line, want) {
				t.Errorf("written as %.600q (%v)\nthe apply writes %.600q (%d bytes, %d written)", line, err, want, len(want), len(line))
			}
		})
	}
	if !slices.Equal(notHeld, reportsNotHeld) {
		t.Errorf("the reports a report cannot hold are %q, listed %q", notHeld, reportsNotHeld)
	}
	if len(rows) < 50 {
		t.Errorf("%d result rows", len(rows))
	}
}

// WHEN a failure message holds invalid UTF-8 beside a line break THEN it is written as text: each invalid run "?" and the
// line break a space (as testAFailureMessageOfInvalidUtf8BesideALineBreakIsWrittenAsText; the fixture is JSON, which holds no
// such byte).
func TestAFailureMessageOfInvalidUTF8IsWrittenAsText(t *testing.T) {
	line, err := writeResult(report{Failed: []apply.Failure{{ID: "geo-catalog", Stage: "apply", Message: "a\xff\nb\xe2\x82"}}})
	want := `{"version":2,"failed":[{"id":"geo-catalog","stage":"apply","message":"a? b?"}]}` + "\n"
	if err != nil || string(line) != want {
		t.Errorf("written as %q (%v), want %q", line, err, want)
	}
}

// WHEN a line with its failure messages shortened is exactly at the bound THEN it is written; one byte over it THEN the report is
// refused (no report within the contract's bounds reaches apply.MaxLine once shortened, so the bound is a smaller one here).
func TestALineThatDoesNotFitEvenShortenedIsRefused(t *testing.T) {
	r := report{Failed: []apply.Failure{{ID: "geo-catalog", Stage: "apply", Message: strings.Repeat("a", 40)}}}
	want := `{"version":2,"failed":[{"id":"geo-catalog","stage":"apply","message":"left out to fit the result line"}]}` + "\n"
	if line, err := writeLine(r, len(want)); err != nil || string(line) != want {
		t.Errorf("at the bound: written as %q (%v), want %q", line, err, want)
	}
	refused := "the report does not fit one result line of " + strconv.Itoa(len(want)-1) + " bytes, even with its failure messages shortened"
	if line, err := writeLine(r, len(want)-1); err == nil || err.Error() != refused {
		t.Errorf("one byte over: written as %q (%v), want the refusal %q", line, err, refused)
	}
}

// WHEN a request holds what PHP's json_decode() refuses, though Go's decoder takes it THEN the Outpost refuses it as the apply
// does; and an unknown field is named as PHP's json_encode() writes it. The fixture holds none of these (checked with PHP 8.4).
func TestTheOutpostReadsJSONAsPHPDoes(t *testing.T) {
	for _, c := range []struct{ name, stdin, refused string }{
		{"invalid UTF-8 in a string", "{\"version\":2,\"trigger\":\"manual\",\"issues\":[{\"message\":\"\xff\"}]}", "the request is not one JSON object"},
		{"a lone low surrogate", `{"version":2,"trigger":"manual","x":"\udc00"}`, "the request is not one JSON object"},
		{"a high surrogate without its pair", `{"version":2,"trigger":"manual","x":"\ud800\u0041"}`, "the request is not one JSON object"},
		{"a key that starts with NUL", `{"version":2,"trigger":"manual","dnsbl":{"\u0000g":1}}`, "the request is not one JSON object"},
		{"an unknown field with a slash and non-ASCII", `{"version":2,"trigger":"manual","a/é":1}`, `the request has the unknown field "a\/\u00e9"`},
	} {
		if _, err := decodeRequest([]byte(c.stdin)); err == nil || err.Error() != c.refused {
			t.Errorf("%s: refused for %v, the apply refuses it for %q", c.name, err, c.refused)
		}
	}
	if _, err := decodeRequest([]byte(`{"version":2,"trigger":"manual","pendingToken":"\ud83d\ude00"}`)); err != nil {
		t.Errorf("a surrogate pair is a character, refused for %v", err)
	}
}

// asReport is the report raw as a report, applied in the order written; ok is false when a report cannot hold it, as for a list
// that is null, which the apply refuses as not a list.
func asReport(raw []byte) (report, bool) {
	var present map[string]json.RawMessage
	if json.Unmarshal(raw, &present) != nil {
		return report{}, false
	}
	for _, l := range []string{"removed", "changedAliases", "failed"} {
		if string(present[l]) == "null" {
			return report{}, false
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in struct {
		Applied        json.RawMessage `json:"applied"`
		Removed        []string        `json:"removed"`
		ChangedAliases []string        `json:"changedAliases"`
		IPChanged      json.RawMessage `json:"ipChanged"`
		DNSBLChanged   json.RawMessage `json:"dnsblChanged"`
		ReloadLaunched json.RawMessage `json:"reloadLaunched"`
		Failed         []struct {
			ID      string  `json:"id"`
			Stage   string  `json:"stage"`
			Message *string `json:"message"`
		} `json:"failed"`
	}
	if dec.Decode(&in) != nil {
		return report{}, false
	}
	r := report{Removed: in.Removed, ChangedAliases: in.ChangedAliases}
	for _, f := range []struct {
		raw json.RawMessage
		to  **bool
	}{{in.IPChanged, &r.IPChanged}, {in.DNSBLChanged, &r.DNSBLChanged}, {in.ReloadLaunched, &r.ReloadLaunched}} {
		if f.raw == nil {
			continue
		}
		var b bool
		if string(f.raw) == "null" || json.Unmarshal(f.raw, &b) != nil {
			return report{}, false
		}
		*f.to = &b
	}
	for _, f := range in.Failed {
		if f.Message == nil {
			return report{}, false
		}
		r.Failed = append(r.Failed, apply.Failure{ID: f.ID, Stage: f.Stage, Message: *f.Message})
	}
	if in.Applied != nil {
		dec := json.NewDecoder(bytes.NewReader(in.Applied))
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return report{}, false
		}
		for dec.More() {
			id, _ := dec.Token()
			var g string
			if dec.Decode(&g) != nil {
				return report{}, false
			}
			r.Applied = append(r.Applied, appliedAt{ID: id.(string), Generation: g})
		}
	}
	return r, true
}
